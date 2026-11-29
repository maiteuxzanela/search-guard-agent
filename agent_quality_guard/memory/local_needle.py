"""Engine Local do Needle 3 (Cactus Needle On-Device).
Executa busca semântica, léxica e relacional 100% localmente no sistema de arquivos,
preservando integridade de nós AST, chamadores e restrição estrita de tokens.

O corpo pesado (walk + leitura + AST) roda em worker thread via `asyncio.to_thread`
para não bloquear o event loop do servidor MCP (cause of MCP -32001 timeouts).
"""

import ast
import asyncio
import logging
import math
import os
import re
import subprocess
import threading
import time
from fnmatch import fnmatch
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ..core.schemas import CHARS_PER_TOKEN, Needle3Query, Needle3Response, Needle3Snippet
from .ast_cache import file_size_allowed, file_stat_key, get_file_index, set_file_index
from .tree_sitter_guard import TreeSitterGuard

logger = logging.getLogger("agent_quality_guard.needle.local")

# Teto de arquivos candidatos por busca (defesa contra workspace de dezenas de GB).
# Ao atingir o teto, o walk para e a resposta indica truncamento — o chamador
# deve restringir `scope` em vez de varrer a árvore inteira.
MAX_CANDIDATE_FILES = 800

# TICKET-HARNESS-64 — Chunking adaptativo: um bloco lexical nunca excede
# MAX_LEXICAL_CHUNK_LINES linhas *nem* MAX_LEXICAL_CHUNK_CHARS caracteres.
# O teto de caracteres protege o orçamento de tokens contra payloads densos
# (JS minificado, JSON compacto em uma única linha) que chegariam como um
# bloco gigante e estourariam a janela cirúrgica.
MAX_LEXICAL_CHUNK_LINES = 50
MAX_LEXICAL_CHUNK_CHARS = 1800

# TICKET-SGA-03 — Sandbox de Workspace/Scope (prevenção de path traversal).
# Toda busca cirúrgica opera sob raízes canônicas autorizadas: a env
# ``CIRURGIC_ALLOWED_ROOTS`` (separada por ``:`` ou ``,``) lista caminhos
# ABSOLUTOS permitidos; sem ela, a única raiz autorizada é o workspace
# resolvido atual (comportamento legado). A validação canônica
# (``Path.resolve`` + ``is_relative_to``) bloqueia ``..``, symlinks e
# caminhos absolutos que tentem escapar da sandbox, com erro explícito —
# nunca varredura silenciosa fora do perímetro.
ALLOWED_ROOTS_ENV = "CIRURGIC_ALLOWED_ROOTS"

# TICKET-SGA-06 — Denylist rígida de diretórios de sistema operacional.
# Independente da allowlist (que é opt-in), nenhum workspace/scope pode
# apontar para raízes críticas do SO, para um descendente delas ou para um
# ancestral que as contenha (ex.: "/", "/usr"). O fluxo padrão continua sem
# atrito: projetos e worktrees do usuário (``~/.local/share/opencode/...``)
# são aceitos livremente; só o perímetro de sistema é vedado.
STRICT_SANDBOX_ENV = "CIRURGIC_SANDBOX_STRICT"
SYSTEM_RESTRICTED_MESSAGE = "Acesso negado: diretório de sistema restrito"
SYSTEM_RESTRICTED_ROOTS: frozenset[Path] = frozenset(
    resolved
    for p in (
        "/",
        "/etc",
        "/sys",
        "/proc",
        "/dev",
        "/boot",
        "/root",
        "/bin",
        "/sbin",
        "/lib",
        "/usr/bin",
        "/usr/sbin",
    )
    for candidate_path in (Path(p),)
    for resolved in (
        candidate_path,
        (candidate_path.resolve() if candidate_path.exists() else candidate_path),
    )
)

_ROOT_SPLIT_RE = re.compile(r"[:,]")


class SandboxViolationError(ValueError):
    """Tentativa de path traversal / workspace fora das raízes autorizadas.

    Subclasse de ``ValueError``: chamadores legados que já capturam
    ``ValueError`` continuam funcionando; o servidor MCP mapeia explicitamente
    para ``{"status": "error", "error": "sandbox_violation"}``.
    """

    def __init__(
        self,
        message: str,
        *,
        path: Optional[Path] = None,
        allowed_roots: Optional[List[Path]] = None,
    ) -> None:
        super().__init__(message)
        self.path = path
        self.allowed_roots = list(allowed_roots or [])


def _strict_sandbox_enabled() -> bool:
    """``True`` quando ``CIRURGIC_SANDBOX_STRICT`` pede whitelist corporativa.

    A flag é opt-in: ausente/``0``/``false`` mantém o fluxo padrão sem atrito,
    em que qualquer workspace de projeto (incluindo worktrees) é aceito.

    Exemplo:
        >>> isinstance(_strict_sandbox_enabled(), bool)
        True
    """
    raw = os.environ.get(STRICT_SANDBOX_ENV, "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def ensure_not_system_restricted(path: Path, *, context: str = "path") -> Path:
    """Resolve ``path`` e veda diretórios críticos do sistema operacional.

    Bloqueia três formas de tocar o perímetro de sistema: o próprio diretório
    restrito (``/etc``), um descendente dele (``/etc/passwd``) e um ancestral
    que o contenha (``/usr`` contém ``/usr/bin``). A raiz ``/`` é bloqueada
    apenas por igualdade exata, já que todo caminho absoluto é relativo a ela.
    A checagem roda depois de ``Path.resolve`` para impedir bypass via symlink
    ou ``..``.

    Exemplo:
        >>> ensure_not_system_restricted(Path.cwd()) == Path.cwd().resolve()
        True
    """
    resolved = Path(path).expanduser().resolve()
    # Também inspeciona o caminho absoluto sem seguir symlinks: aliases do SO
    # como ``/lib -> /usr/lib`` precisam ser bloqueados pelo nome, não só pelo
    # alvo canônico.
    absolute = Path(os.path.abspath(Path(path).expanduser()))
    for candidate in (resolved, absolute):
        for restricted in SYSTEM_RESTRICTED_ROOTS:
            if candidate == restricted:
                raise SandboxViolationError(
                    SYSTEM_RESTRICTED_MESSAGE,
                    path=resolved,
                    allowed_roots=sorted(SYSTEM_RESTRICTED_ROOTS, key=str),
                )
            # A raiz do filesystem ("/") não é tratada como "ancestral de tudo":
            # todo caminho absoluto é relativo a ela, o que bloquearia o usuário
            # inteiro. Para "/" vale apenas a igualdade exata acima.
            if restricted == Path("/"):
                continue
            if candidate.is_relative_to(restricted) or restricted.is_relative_to(
                candidate
            ):
                raise SandboxViolationError(
                    SYSTEM_RESTRICTED_MESSAGE,
                    path=resolved,
                    allowed_roots=sorted(SYSTEM_RESTRICTED_ROOTS, key=str),
                )
    return resolved


def _configured_allowed_roots() -> List[Path]:
    """Parseia ``CIRURGIC_ALLOWED_ROOTS`` em raízes canônicas (``[]`` se ausente).

    Entradas relativas/vazias são ignoradas com warning: configuração inválida
    não pode derrubar a busca — o fallback é a raiz do workspace.

    Exemplo:
        >>> roots = _configured_allowed_roots()
        >>> roots == [] or all(p.is_absolute() for p in roots)
        True
    """
    raw = os.environ.get(ALLOWED_ROOTS_ENV, "")
    roots: List[Path] = []
    for chunk in _ROOT_SPLIT_RE.split(raw):
        item = chunk.strip()
        if not item:
            continue
        candidate = Path(item).expanduser()
        if not candidate.is_absolute():
            logger.warning(
                "Sandbox: entrada relativa em %s ignorada (%r) — use caminhos absolutos.",
                ALLOWED_ROOTS_ENV,
                item,
            )
            continue
        resolved = candidate.resolve()
        if resolved not in roots:
            roots.append(resolved)
    return roots


def resolve_allowed_roots(workspace_root: Path) -> List[Path]:
    """Raízes autorizadas efetivas segundo a política de sandbox vigente.

    Precedência: ``CIRURGIC_ALLOWED_ROOTS`` (whitelist explícita) > modo
    estrito (``CIRURGIC_SANDBOX_STRICT=1``, que confia apenas no diretório de
    trabalho corrente) > fluxo padrão sem atrito (a própria raiz do workspace).

    Exemplo:
        >>> ws = Path.cwd().resolve()
        >>> resolve_allowed_roots(ws) == [ws] or all(r.is_absolute() for r in resolve_allowed_roots(ws))
        True
    """
    configured = _configured_allowed_roots()
    if configured:
        return configured
    if _strict_sandbox_enabled():
        return [Path.cwd().resolve()]
    return [Path(workspace_root).resolve()]


def ensure_within_allowed_roots(
    path: Path, allowed_roots: List[Path], *, context: str
) -> Path:
    """Resolve ``path`` canonicamente e exige contenção em alguma raiz autorizada.

    Symlinks e ``..`` são resolvidos ANTES da comparação: um symlink interno
    apontando para fora da sandbox é tratado como violação, não como alvo
    legítimo. Diretórios críticos do SO são rejeitados mesmo que constem na
    allowlist (denylist de sistema é inegociável).

    Exemplo:
        >>> p = ensure_within_allowed_roots(Path.cwd(), [Path.cwd()], context="demo")
        >>> p == Path.cwd().resolve()
        True
    """
    resolved = ensure_not_system_restricted(path, context=context)
    for root in allowed_roots:
        if resolved.is_relative_to(root):
            return resolved
    roots_txt = ", ".join(str(r) for r in allowed_roots) or "<none>"
    raise SandboxViolationError(
        f"Sandbox violation ({context}): '{path}' resolves to '{resolved}' "
        f"outside allowed roots [{roots_txt}] — set {ALLOWED_ROOTS_ENV} "
        f"to permit this path.",
        path=resolved,
        allowed_roots=allowed_roots,
    )

# TICKET-HARNESS-64 — Stopwords bilíngues (PT-BR / EN) compartilhadas entre
# as duas rotas (léxica em qmd_search e simbólica aqui). Perguntas naturais
# carregam ruído gramatical ("como", "onde", "how", "does") que dilui o
# pattern léxico e desperdiça tokens. qmd_search importa este conjunto.
STOPWORDS_PT = frozenset(
    {
        "como", "onde", "qual", "quais", "quando", "quem", "para", "com",
        "por", "sem", "dos", "das", "nos", "nas", "num", "numa", "que",
        "uma", "uns", "umas", "este", "esta", "está", "isso", "isto",
        "aqui", "pelo", "pela", "pelos", "pelas", "mais", "menos", "muito",
        "sobre", "entre", "depois", "antes", "funciona", "fazer", "estao",
        "estão", "ser", "foi", "sao", "são", "tem", "nao", "não", "sim",
        "ele", "ela", "eles", "elas", "seu", "sua", "seus", "suas", "meu",
        "minha", "ao", "aos", "as", "os", "um", "de", "do", "da", "em",
        "no", "na", "se", "ou", "e", "o", "a",
    }
)

STOPWORDS_EN = frozenset(
    {
        "what", "where", "when", "which", "who", "whom", "whose", "why",
        "how", "does", "did", "done", "with", "from", "into", "onto",
        "upon", "about", "above", "below", "under", "over", "between",
        "through", "during", "before", "after", "this", "that", "these",
        "those", "have", "has", "had", "been", "being", "were", "was",
        "are", "the", "and", "for", "nor", "but", "yet", "can", "will",
        "just", "should", "would", "could", "now", "not", "only", "very",
        "some", "any", "all", "both", "each", "few", "more", "most",
        "other", "such", "than", "too", "same", "work", "works", "working",
        "use", "used", "using", "get", "gets", "got", "make", "makes",
        "made", "is", "in", "on", "at", "to", "of", "by", "as", "or",
        "if", "it", "be", "do", "an", "a",
    }
)

STOPWORDS = STOPWORDS_PT | STOPWORDS_EN

# Fronteiras camelCase / PascalCase e runs de dígitos:
# ``evaluateFailoverCooldown`` -> evaluate, Failover, Cooldown.
_CAMEL_PART_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")


def substantive_terms(tokens: Any, min_length: int = 2) -> List[str]:
    """Retorna os termos substantivos com fallback seguro.

    Regra de fallback (TICKET-HARNESS-64): quando TODOS os tokens são
    stopwords (ex.: busca literal por ``"from to"``), os tokens originais são
    preservados para que o pattern nunca fique vazio. Tokens com menos de
    ``min_length`` caracteres e duplicatas são descartados.

    Exemplo:
        >>> substantive_terms(["Como", "funciona", "Needle"])
        ['needle']
    """
    raw: List[str] = []
    seen: Set[str] = set()
    for token in tokens:
        lowered = str(token).lower()
        if len(lowered) < min_length or lowered in seen:
            continue
        seen.add(lowered)
        raw.append(lowered)
    kept = [token for token in raw if token not in STOPWORDS]
    return kept or raw


# TICKET-HARNESS-41 — extração universal multi-linguagem via Tree-Sitter.
# Nomes canônicos do tree_sitter_language_pack (ex.: "csharp", não "c_sharp").
# Este mapa é EXCLUSIVO do extrator: o TreeSitterGuard mantém seu próprio
# LANGUAGE_BY_LEGACY (".cs" -> "c_sharp", indisponível) sem alteração.
NEEDLE_LANGUAGE_BY_EXTENSION: Dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".mts": "typescript",
    ".cts": "typescript",
    ".go": "go",
    ".rs": "rust",
    ".dart": "dart",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".java": "java",
    ".cs": "csharp",
}

# Extensões elegíveis para o caminho Tree-Sitter (fallback por família abaixo).
TS_EXTRACT_EXTENSIONS = frozenset(NEEDLE_LANGUAGE_BY_EXTENSION)
# Fallbacks graciosos quando o caminho Tree-Sitter falha/retorna vazio:
# Python -> stdlib ast; JS/TS -> regex legada; demais -> chunks léxicos.
PY_FALLBACK_EXTENSIONS = frozenset({".py", ".pyi"})
JS_FALLBACK_EXTENSIONS = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"})
# Nomes de idioma do pack para a família JS/TS (enriquecimento hook/API).
_JS_FAMILY_LANGUAGES = frozenset({"javascript", "typescript", "tsx"})

# TICKET-HARNESS-64 — Código-fonte é o alvo primário da busca cirúrgica;
# docs/dados nunca podem consumir o teto de candidatos antes da implementação.
SOURCE_EXTENSIONS = frozenset(NEEDLE_LANGUAGE_BY_EXTENSION)
DOC_DATA_EXTENSIONS = frozenset({".rules", ".md", ".json", ".yaml", ".yml", ".toml"})
ALLOWED_EXTENSIONS = SOURCE_EXTENSIONS | DOC_DATA_EXTENSIONS

# Denylist de bundles e artefatos derivados (duplicam semântica com conteúdo
# minificado). Padrões universais de artefato gerado — sem regras particulares
# de ambientes locais (TICKET-SGA-05: heurísticas locais como ``panel/*.js``
# migraram para ``.cirurgicignore`` / parâmetro ``exclude_patterns``).
IGNORED_ARTIFACT_SUFFIXES = (".min.js", ".min.mjs", ".bundle.js", ".map")

# TICKET-SGA-05 — Exclusões universais padrão (seguras em qualquer repositório):
# controle de versão, caches de gerenciadores de pacotes/qualidade e build
# artifacts amplamente adotados. Regras particulares de um ambiente local NÃO
# podem morar aqui: elas entram via `.cirurgicignore` (raiz do workspace) ou
# pelo parâmetro opcional `exclude_patterns` das tools de busca. Fonte única
# compartilhada com a rota léxica (`memory/qmd_search.py`).
UNIVERSAL_EXCLUDED_DIRS = frozenset(
    {
        # Núcleo canônico exigido pelo TICKET-SGA-05:
        ".git", "node_modules", "dist", "__pycache__", ".venv",
        ".pytest_cache", ".mypy_cache",
        # Caches/build artifacts universalmente adotados (mantidos da denylist
        # anterior para não alterar o comportamento da suíte):
        "venv", "build", "target", ".cache", ".parcel-cache", ".turbo",
        ".ruff_cache", ".tox", "coverage", "vendor", "third_party",
        ".expo", ".next", "out", "android",
    }
)

# Nome canônico do arquivo de exclusão por-workspace (subset de .gitignore).
CIRURGICIGNORE_FILENAME = ".cirurgicignore"

# TICKET-SGA-16a — Paridade das camadas de exclusão: a rota AST (walk do
# Needle) honra o `.gitignore` do workspace, como a rota léxica (ripgrep) já
# faz nativamente. A camada é ADITIVA e LIGADA por padrão; o desligamento é
# emergencial via `CIRURGIC_USE_GITIGNORE=0` (lido a cada busca, como o gate
# Tree-Sitter). A semântica de negação/ancoragem/`**`/`.gitignore` aninhado é
# delegada ao próprio git em uma listagem em lote — sem dependência nova.
GITIGNORE_ENV = "CIRURGIC_USE_GITIGNORE"
GITIGNORE_EXCLUDE_FILE = ".gitignore"
# Cota do probe de repositório e da listagem em lote (batch). Estouro ou erro
# => camada não aplicada (fallback que nunca over-exclui).
GITIGNORE_PROBE_TIMEOUT_S = 10.0
GITIGNORE_LIST_TIMEOUT_S = 15.0

# TICKET-SGA-16c — Camada de ignore GLOBAL do usuário (vale para qualquer
# workspace, sem arquivo por repositório). Resolvida a cada merge, nunca em
# tempo de import, para que HOME/XDG vigentes (inclusive hermético) valham:
#   CIRURGIC_GLOBAL_IGNORE (caminho absoluto) > $XDG_CONFIG_HOME/search-guard/
#   ignore > ~/.config/search-guard/ignore.
# Ligada por padrão quando o arquivo existe; o desligamento é emergencial via
# CIRURGIC_USE_GLOBAL_IGNORE=0 (também false/off/no). Mesmo normalizador do
# `.cirurgicignore` (sem negação). Arquivo ausente/ilegível = camada vazia.
GLOBAL_IGNORE_ENV = "CIRURGIC_GLOBAL_IGNORE"
GLOBAL_IGNORE_DISABLE_ENV = "CIRURGIC_USE_GLOBAL_IGNORE"
GLOBAL_IGNORE_CONFIG_SUBDIR = ("search-guard",)
GLOBAL_IGNORE_FILENAME = "ignore"

# Nomes canônicos das camadas de exclusão de candidatos (ordem estável).
LAYER_BUILTINS = "builtins"
LAYER_WORKSPACE_IGNORE = "workspace_ignore"
LAYER_GLOBAL_IGNORE = "global_ignore"
LAYER_EXPLICIT_PATTERNS = "explicit_patterns"
LAYER_GITIGNORE = "gitignore"

# TICKET-SGA-16b — deadline interno do walk de candidatos (rota AST).
# O timeout externo (asyncio.wait_for) só cancela o await; a thread do walk
# seguiria varrendo a árvore depois da resposta. O deadline ABSOLUTO e
# monotônico interrompe a coleta, preserva o que já entrou nas filas e marca
# a lane ``walk_deadline`` como degradada.
WALK_DEADLINE_LANE = "walk_deadline"
# Amostragem barata do relógio: no máximo uma leitura por diretório e uma a
# cada N candidatos considerados (nunca por arquivo). N fica na faixa 32..128.
WALK_DEADLINE_CHECK_EVERY = 64
WALK_DEADLINE_WARNING = (
    "candidate walk stopped at the request deadline; results are partial — "
    "narrow `scope` or raise timeout_s for full recall."
)


def has_glob_chars(pattern: str) -> bool:
    """True quando o padrão contém curingas (`*`, `?` ou `[`)."""
    return any(ch in pattern for ch in "*?[")


def normalize_ignore_pattern(line: str) -> Optional[str]:
    """Normaliza uma linha de `.cirurgicignore`/`exclude_patterns`.

    Regras (TICKET-SGA-05): `#` no início é comentário, linhas em branco são
    ignoradas, espaços nas bordas e prefixos `./` ou `/` são removidos, e
    `/` final marca diretório. Negação com `!` NÃO é suportada.

    Exemplo:
        >>> normalize_ignore_pattern("  ./screenshots/  ")
        'screenshots/'
    """
    raw = line.strip()
    if not raw or raw.startswith("#"):
        return None
    if raw.startswith("!"):
        logger.debug("cirurgicignore: negação '!' não suportada, linha ignorada: %s", raw)
        return None
    while raw.startswith("./"):
        raw = raw[2:]
    raw = raw.lstrip("/")
    if not raw:
        return None
    return raw


def load_cirurgicignore(workspace_root: Path) -> List[str]:
    """Carrega padrões de exclusão de ``.cirurgicignore`` na raiz do workspace.

    Lê apenas se o arquivo existir; linhas em branco e comentários `#` são
    descartados. A ausência do arquivo é o caso canônico (retorna lista vazia).
    """
    ignore_file = Path(workspace_root) / CIRURGICIGNORE_FILENAME
    return _read_ignore_file(ignore_file, "cirurgicignore")


def global_ignore_layer_enabled() -> bool:
    """Gate da camada de ignore global (lido a cada merge).

    Ligada por padrão. ``CIRURGIC_USE_GLOBAL_IGNORE`` com valor
    ``0``/``false``/``off``/``no`` desliga a camada; os demais valores (ou
    ausência) mantêm o comportamento padrão.
    """
    raw = os.environ.get(GLOBAL_IGNORE_DISABLE_ENV)
    if raw is None:
        return True
    return raw.strip().lower() not in {"0", "false", "off", "no"}


def global_ignore_path() -> Path:
    """Resolve o caminho do arquivo de ignore global do usuário (sem I/O).

    Ordem: ``CIRURGIC_GLOBAL_IGNORE`` (absoluto, se definido e não vazio);
    senão ``$XDG_CONFIG_HOME/search-guard/ignore``; senão
    ``~/.config/search-guard/ignore``. É resolvido a cada chamada — nunca em
    tempo de import — para que o HOME/XDG vigente valha, inclusive sob
    ambiente hermético (nenhum caminho absoluto de ``/home`` é fixado).
    """
    override = os.environ.get(GLOBAL_IGNORE_ENV, "").strip()
    if override:
        # TICKET-SGA-23 item 3: o contrato documentado exige caminho absoluto.
        # Aceitar relativo o resolveria contra o cwd vigente, tornando a
        # descoberta dependente de onde o processo foi iniciado. Caminho
        # relativo é ignorado (comportamento de "arquivo ausente", sem erro).
        candidate = Path(override).expanduser()
        if candidate.is_absolute():
            return candidate
        # Sentinela absoluta e inexistente: o carregador devolve lista vazia
        # (camada ausente) sem depender do cwd nem levantar exceção.
        return Path("/dev/null/search-guard-ignore-disabled")
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg).expanduser() if xdg else Path.home() / ".config"
    return base.joinpath(*GLOBAL_IGNORE_CONFIG_SUBDIR) / GLOBAL_IGNORE_FILENAME


def load_global_ignore() -> List[str]:
    """Padrões do arquivo de ignore global do usuário (lista vazia se ausente).

    Arquivo ausente, ilegível ou camada desligada resultam em lista vazia:
    nunca erro, nunca over-exclusão. Usa o mesmo normalizador restrito do
    ``.cirurgicignore`` (sem negação `!`).
    """
    if not global_ignore_layer_enabled():
        return []
    return _read_ignore_file(global_ignore_path(), "global ignore")


def _read_ignore_file(ignore_file: Path, label: str) -> List[str]:
    """Lê e normaliza um arquivo de exclusões (ausente/ilegível => vazio)."""
    try:
        text = ignore_file.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return []
    except OSError as read_err:
        logger.debug("%s: ilegível (%s) — seguindo sem extras", label, read_err)
        return []
    patterns: List[str] = []
    for line in text.splitlines():
        normalized = normalize_ignore_pattern(line)
        if normalized and normalized not in patterns:
            patterns.append(normalized)
    return patterns


def merge_exclude_patterns(
    explicit: Optional[Sequence[str]],
    workspace_root: Path,
    *,
    workspace_ignore: Optional[Sequence[str]] = None,
    global_ignore: Optional[Sequence[str]] = None,
) -> List[str]:
    """Mescla exclusões explícitas, do workspace e do usuário.

    A ordem é estável (explícitos do chamador, ``.cirurgicignore`` do
    workspace e, por último, o ignore global do usuário) e duplicatas são
    removidas — o resultado é a fonte única de exclusões adicionais aplicada às
    rotas léxica (ripgrep/grep) e AST (walk do Needle). A camada global
    (TICKET-SGA-16c) é aditiva e nunca remove builtins nem as demais camadas.
    """
    merged: List[str] = []
    # TICKET-SGA-23 item 3: o chamador que já leu os arquivos para reportar as
    # camadas pode reusar as listas, evitando uma segunda leitura do ignore
    # global por descoberta. ``None`` mantém o carregamento padrão.
    sources = (
        explicit,
        load_cirurgicignore(workspace_root) if workspace_ignore is None else workspace_ignore,
        load_global_ignore() if global_ignore is None else global_ignore,
    )
    for source in sources:
        if not source:
            continue
        for item in source:
            normalized = normalize_ignore_pattern(str(item))
            if normalized and normalized not in merged:
                merged.append(normalized)
    return merged


def path_is_excluded(rel_path: str, patterns: Sequence[str]) -> bool:
    """Avalia se um caminho relativo casa com algum padrão de exclusão.

    Semântica (documentada, estável):
    * nome puro (``screenshots``) casa em qualquer nível, como arquivo ou dir;
    * padrão com ``/`` (``panel/*.js``) é ancorado na raiz do workspace;
    * ``/`` final (``legacy/``) marca diretório (casa com o dir e seus filhos);
    * negação com ``!`` não é suportada (linhas já descartadas no carregamento).

    Exemplo:
        >>> path_is_excluded("pkg/screenshots/shot.py", ["screenshots"])
        True
        >>> path_is_excluded("x/panel/app.js", ["panel/*.js"])
        False
    """
    if not patterns:
        return False
    parts = [p for p in str(rel_path).replace("\\", "/").split("/") if p and p != "."]
    if not parts:
        return False
    for depth in range(1, len(parts) + 1):
        prefix_parts = parts[:depth]
        prefix = "/".join(prefix_parts)
        last = prefix_parts[-1]
        for pattern in patterns:
            core = pattern.rstrip("/")
            if not core:
                continue
            if "/" in core:
                # Ancorado na raiz: casa com o próprio prefixo (o subtree é
                # coberto pela iteração sobre todos os prefixos).
                if prefix == core or fnmatch(prefix, core):
                    return True
            elif has_glob_chars(core):
                if fnmatch(last, core):
                    return True
            elif last == core:
                return True
    return False


def exclude_patterns_to_rg_globs(patterns: Sequence[str]) -> List[str]:
    """Converte padrões em negations de glob do ripgrep (otimização de latência).

    Apenas nomes puros (sem ``/``) são empurrados para o ripgrep: nesse caso a
    semântica de matching coincide exatamente com :func:`path_is_excluded`
    (``**/nome`` casa em qualquer nível). Padrões ancorados com ``/`` ficam sob
    o filtro determinístico em Python, que preserva a ancoragem na raiz — o
    ripgrep com caminhos absolutos não garante o mesmo comportamento.
    """
    globs: List[str] = []
    for pattern in patterns:
        core = pattern.rstrip("/")
        if not core or "/" in core:
            continue
        globs.append(f"!**/{core}")
        globs.append(f"!**/{core}/**")
    return globs


def gitignore_layer_enabled() -> bool:
    """Gate da camada `.gitignore` na rota AST (lido a cada chamada).

    Ligada por padrão, para paridade com a rota léxica. ``CIRURGIC_USE_GITIGNORE``
    com valor ``0``/``false``/``off``/``no`` desliga a camada como escape
    emergencial — os demais valores (ou ausência) mantêm a camada ativa.
    """
    raw = os.environ.get(GITIGNORE_ENV)
    if raw is None:
        return True
    return raw.strip().lower() not in {"0", "false", "off", "no"}


def exclusion_layer_names(
    *,
    gitignore_applied: bool,
    workspace_ignore_applied: bool = False,
    global_ignore_applied: bool = False,
    explicit_patterns_applied: bool = False,
) -> Tuple[str, ...]:
    """Nomes das camadas aditivas de exclusão aplicadas (função pura, sem I/O).

    Ordem estável: ``builtins`` sempre presente; depois ``workspace_ignore``,
    ``global_ignore`` e ``explicit_patterns`` quando há padrões efetivos;
    ``gitignore`` apenas quando a camada foi de fato aplicada nesta descoberta
    de candidatos.

    Exemplo:
        >>> exclusion_layer_names(
        ...     gitignore_applied=False,
        ...     workspace_ignore_applied=True,
        ...     global_ignore_applied=True,
        ... )
        ('builtins', 'workspace_ignore', 'global_ignore')
    """
    layers: List[str] = [LAYER_BUILTINS]
    if workspace_ignore_applied:
        layers.append(LAYER_WORKSPACE_IGNORE)
    if global_ignore_applied:
        layers.append(LAYER_GLOBAL_IGNORE)
    if explicit_patterns_applied:
        layers.append(LAYER_EXPLICIT_PATTERNS)
    if gitignore_applied:
        layers.append(LAYER_GITIGNORE)
    return tuple(layers)


def _deadline_remaining(deadline: Optional[float]) -> float:
    """Segundos restantes até o deadline (``+inf`` quando não há deadline)."""
    if deadline is None:
        return math.inf
    return deadline - time.perf_counter()


def deadline_from_timeout(timeout_s: Any) -> Optional[float]:
    """Converte orçamento relativo (segundos) em deadline absoluto monotônico.

    Apenas número finito > 0 gera deadline (``bool`` não conta). ``None``,
    zero, negativo, NaN/inf ou texto retornam ``None`` — sem deadline, o walk
    mantém o comportamento legado. O campo ``timeout_s`` pertence à query
    (TICKET-SGA-16b, do Túlio) e é lido por ``getattr`` em ``_search_blocking``;
    este módulo não o declara.
    """
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)):
        return None
    seconds = float(timeout_s)
    if not math.isfinite(seconds) or seconds <= 0:
        return None
    return time.perf_counter() + seconds


def _bounded_timeout(base: float, deadline: Optional[float]) -> Optional[float]:
    """Timeout de subprocesso limitado ao tempo restante (None = já vencido)."""
    remaining = _deadline_remaining(deadline)
    if math.isinf(remaining):
        return base
    if remaining <= 0:
        return None
    return min(base, remaining)


class GitIgnoreIndex:
    """Caminhos ignorados pelo git, relativos à raiz do workspace.

    ``files`` guarda caminhos exatos de arquivos ignorados; ``dirs`` guarda
    diretórios inteiramente ignorados (a listagem do git os colapsa com
    ``--directory``). Qualquer descendente de um diretório em ``dirs`` está
    ignorado — mesma semântica de poda do git (não há re-inclusão de arquivo
    sob diretório excluído).
    """

    __slots__ = ("files", "dirs")

    def __init__(self, files: Iterable[str] = (), dirs: Iterable[str] = ()) -> None:
        self.files = frozenset(files)
        self.dirs = frozenset(dirs)

    def is_ignored(self, rel_path: str) -> bool:
        """Avalia um caminho relativo à raiz contra o índice do git.

        Exemplo:
            >>> GitIgnoreIndex(dirs=["build"]).is_ignored("build/x.py")
            True
        """
        parts = [
            part
            for part in str(rel_path).replace("\\", "/").split("/")
            if part and part != "."
        ]
        if not parts:
            return False
        for depth in range(1, len(parts) + 1):
            prefix = "/".join(parts[:depth])
            if prefix in self.dirs:
                return True
            if depth == len(parts) and prefix in self.files:
                return True
        return False


def load_gitignore_index(
    workspace_root: Path,
    deadline: Optional[float] = None,
) -> Optional[GitIgnoreIndex]:
    """Índice dos caminhos ignorados pelo `.gitignore` do workspace via git.

    Delega a semântica ao próprio binário ``git`` (negação ``!``, ancoragem,
    ``**`` e `.gitignore` aninhado), em uma listagem única e em lote — sem
    reimplementar o normalizador restrito do ``.cirurgicignore`` (que descarta
    negação e geraria over-exclusion silenciosa) e sem dependência nova.

    Apenas `.gitignore` entra: ``--exclude-per-directory`` não lê o
    ``.git/info/exclude`` nem o excludes file global, que ficam fora do escopo
    desta camada (TICKET-SGA-16c).

    TICKET-SGA-16b: ``deadline`` (monotônico absoluto) limita o probe e a
    listagem ao tempo restante; vencido, retorna ``None`` antes de gastar
    qualquer processo. A camada nunca estoura o prazo do walk.

    Retorna ``None`` — camada não aplicada — quando não é possível aplicar com
    segurança: ``CIRURGIC_USE_GITIGNORE=0``, git ausente, workspace fora de
    repositório, estouro de cota/deadline ou erro do git. Nesses casos a busca
    segue com as demais camadas, nunca over-excluindo por heurística própria.
    """
    if not gitignore_layer_enabled():
        return None
    root = Path(workspace_root)
    probe_timeout = _bounded_timeout(GITIGNORE_PROBE_TIMEOUT_S, deadline)
    if probe_timeout is None:
        return None
    probe_cmd = ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"]
    try:
        probe = subprocess.run(
            probe_cmd,
            capture_output=True,
            text=True,
            timeout=probe_timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as probe_err:
        logger.debug("gitignore: git indisponível (%s) — camada não aplicada", probe_err)
        return None
    if probe.returncode != 0 or probe.stdout.strip() != "true":
        logger.debug("gitignore: workspace fora de repositório git — camada não aplicada")
        return None

    list_timeout = _bounded_timeout(GITIGNORE_LIST_TIMEOUT_S, deadline)
    if list_timeout is None:
        return None
    list_cmd = [
        "git",
        "-C",
        str(root),
        "ls-files",
        "-z",
        "--others",
        "--ignored",
        f"--exclude-per-directory={GITIGNORE_EXCLUDE_FILE}",
        "--directory",
    ]
    try:
        listing = subprocess.run(
            list_cmd,
            capture_output=True,
            timeout=list_timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as list_err:
        logger.debug("gitignore: listagem falhou (%s) — camada não aplicada", list_err)
        return None
    if listing.returncode != 0:
        logger.debug(
            "gitignore: ls-files rc=%s — camada não aplicada", listing.returncode
        )
        return None

    files: List[str] = []
    dirs: List[str] = []
    for raw_entry in listing.stdout.split(b"\0"):
        if not raw_entry:
            continue
        entry = raw_entry.decode("utf-8", errors="replace").replace("\\", "/")
        if entry in {".", ".."} or entry.startswith("../"):
            # Workspace é subdiretório do repositório: só o perímetro importa.
            continue
        if entry.endswith("/"):
            dirs.append(entry.rstrip("/"))
        else:
            files.append(entry)
    return GitIgnoreIndex(files, dirs)


def is_ignored_artifact(
    file_path: Path,
    rel_path: str,
    exclude_patterns: Optional[Sequence[str]] = None,
) -> bool:
    """Descarta bundles/artefatos derivados de forma lexical e determinística.

    Sufixos universais (``.min.js``, ``.bundle.js``, ``.map``) sempre contam.
    ``exclude_patterns`` (já mesclados com o ``.cirurgicignore``) é aplicado em
    seguida — é por aí que regras particulares de ambiente (ex.: ``panel/*.js``)
    entram, sem hardcoding no motor.

    Exemplo:
        >>> is_ignored_artifact(Path("app.min.js"), "app.min.js")
        True
        >>> is_ignored_artifact(Path("panel/app.js"), "panel/app.js", ["panel/*.js"])
        True
    """
    name = file_path.name.lower()
    if name.endswith(IGNORED_ARTIFACT_SUFFIXES):
        return True
    return path_is_excluded(rel_path, exclude_patterns or ())

# Classificação de nós Tree-Sitter -> tipo relacional do Needle 3.
_TS_KIND_BY_NODE_TYPE: Dict[str, str] = {
    # Python (paridade de nível superior com o caminho stdlib ast)
    "class_definition": "class",
    "function_definition": "function",
    # JavaScript / TypeScript / TSX
    "class_declaration": "class",
    "abstract_class_declaration": "class",
    "function_declaration": "function",
    "generator_function_declaration": "function",
    "method_definition": "method",
    "interface_declaration": "interface",
    # Go
    "method_declaration": "method",
    # Rust
    "struct_item": "struct",
    "trait_item": "interface",
    "function_item": "function",
    # Dart
    "function_signature": "function",
    "method_signature": "method",
    # Java
    "constructor_declaration": "method",
    "enum_declaration": "class",
    # Kotlin
    "object_declaration": "class",
    # C#
    "struct_declaration": "struct",
}

# Contenção de tipo (class/interface/struct/impl/trait) para promover
# funções descendentes a `type:method` no walk profundo.
_TS_CONTAINER_KINDS = frozenset({"class", "interface", "struct", "impl"})

# Teto de blocos/nós por arquivo (defesa de latência em arquivos patológicos).
MAX_TS_BLOCKS_PER_FILE = 300
MAX_TS_VISITED_NODES = 50_000

# TICKET-HARNESS-41 — gate do caminho Tree-Sitter (LEITURA LAZY, por-chamada).
# ⚠️ DESLIGADO POR PADRÃO: o binding C instalado (tree-sitter 0.26.0 +
# tree_sitter_language_pack 1.22.1) apresenta use-after-free intermitente
# (segfault não-catchable) ao fazer walk profundo de arquivos REAIS — medido
# 13/15 crashes em src/memory/js_ast_guard.js e ~50% em src/core/schemas.py,
# tanto via `.children` quanto via TreeCursor, independente de GC/parser.
# Ative com NEEDLE_TS_EXTRACT=1 quando uma versão corrigida do binding for
# instalada. A flag é lida POR CHAMADA (_ts_extract_enabled), nunca em
# import-time, para permitir testes A/B e paridade FastAPI/MCP.


def _ts_extract_enabled() -> bool:
    """Gate lazy do caminho Tree-Sitter (lê a env a cada chamada, não no import)."""
    return os.environ.get("NEEDLE_TS_EXTRACT", "0") == "1"


class LocalNeedleEngine:
    """Motor de recuperação cirúrgica on-device / local para o ecossistema JEV.
    Dispensa dependência de APIs externas na nuvem, garantindo soberania e baixa latência.
    """

    def __init__(self, workspace_root: Optional[str] = None):
        # TICKET-SGA-03: workspace canônico validado pela sandbox + raízes
        # autorizadas resolvidas uma única vez na construção do engine.
        self.workspace_root = self._resolve_workspace(workspace_root)
        self.allowed_roots: List[Path] = resolve_allowed_roots(self.workspace_root)
        self.candidates_truncated: bool = False
        self.candidates_found: int = 0
        # Registrado por _search_blocking: ident da thread que executou o walk
        # (deve ser != thread do event loop — ver test_search_does_not_block_event_loop).
        self._last_search_thread_ident: Optional[int] = None
        # TICKET-SGA-03 — diagnóstico de resiliência da última busca: warnings
        # operacionais e lanes degradadas (ex.: ['needle_ast'] quando a extração
        # AST falhou por I/O em um dos candidatos).
        self.last_warnings: List[str] = []
        self.last_degraded_lanes: List[str] = []
        # TICKET-SGA-16a — camadas aditivas aplicadas na última descoberta de
        # candidatos (nomes estáveis para diagnóstico/publicação a jusante).
        self.last_exclusion_layers: Tuple[str, ...] = exclusion_layer_names(
            gitignore_applied=False
        )
        # TICKET-SGA-16b — o walk parou no deadline interno (resultado parcial).
        self.walk_deadline_hit: bool = False
        # Diagnóstico: diretórios efetivamente enumerados na última descoberta.
        self.walk_dirs_scanned: int = 0

    def _resolve_workspace(self, workspace_root: Optional[str] = None) -> Path:
        """Resolve a raiz do workspace de forma canônica e validada pela sandbox.

        Política TICKET-SGA-06:

        * Denylist de sistema SEMPRE ativa — ``/``, ``/etc``, ``/sys``,
          ``/proc``, ``/dev``, ``/boot``, ``/root``, ``/bin``, ``/sbin``,
          ``/lib``, ``/usr/bin`` e ``/usr/sbin`` (e seus descendentes/ancestrais)
          viram :class:`SandboxViolationError` com a mensagem
          ``"Acesso negado: diretório de sistema restrito"``.
        * Sem ``CIRURGIC_ALLOWED_ROOTS`` e sem ``CIRURGIC_SANDBOX_STRICT``,
          qualquer workspace de projeto/worktree é aceito (sem atrito).
        * Com a allowlist configurada ou ``CIRURGIC_SANDBOX_STRICT=1``, o
          workspace precisa residir no perímetro autorizado.

        Exemplo:
            >>> LocalNeedleEngine()._resolve_workspace(None) == Path.cwd().resolve()
            True
        """
        raw = Path(workspace_root or os.getcwd()).expanduser()
        # Valida o caminho ORIGINAL (antes de resolver symlinks) para que
        # aliases como ``/lib`` não escapem virando ``/usr/lib``.
        resolved = ensure_not_system_restricted(raw, context="workspace_root")
        ensure_within_allowed_roots(
            resolved, resolve_allowed_roots(resolved), context="workspace_root"
        )
        return resolved

    def tokenize(self, text: str) -> List[str]:
        """Tokeniza em palavras completas + sub-partes camel/snake.

        Além do token completo em lowercase, emite as sub-partes extraídas de
        transições camelCase / PascalCase e de separadores snake_case, para que
        ``evaluateFailoverCooldown`` produza
        ``['evaluatefailovercooldown', 'evaluate', 'failover', 'cooldown']``.
        A ordem é estável e duplicatas são removidas.

        Exemplo:
            >>> LocalNeedleEngine().tokenize("evaluateFailoverCooldown")
            ['evaluatefailovercooldown', 'evaluate', 'failover', 'cooldown']
        """
        tokens: List[str] = []
        seen: Set[str] = set()

        def emit(token: str) -> None:
            lowered = token.lower()
            if not lowered or lowered in seen:
                return
            seen.add(lowered)
            tokens.append(lowered)

        for word in re.findall(r"\w+", text):
            emit(word)
            # Snake_case / kebab-like separators (``\w`` preserva underscore).
            for part in re.split(r"_+", word):
                if not part:
                    continue
                pieces = _CAMEL_PART_RE.findall(part)
                if not pieces:
                    continue
                emit(part)
                for piece in pieces:
                    emit(piece)
        return tokens

    def _estimate_tokens(self, text: str) -> int:
        """Estimativa de tokens via ``CHARS_PER_TOKEN`` (heurística de alta fidelidade).

        ``CHARS_PER_TOKEN = 3.8`` é aproximação orçamentária rápida para
        snippets, não garantia criptográfica estrita de contagem de tokens.
        """
        return max(1, math.ceil(len(text) / CHARS_PER_TOKEN))

    def _extract_ast_blocks(self, file_path: Path) -> List[Dict[str, Any]]:
        """Extrai blocos de código com metadados relacionais de AST (Python)."""
        blocks = []
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
            lines = content.splitlines()
            tree = ast.parse(content, filename=str(file_path))

            for node in ast.iter_child_nodes(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    # Inclui decorators: node.lineno aponta para o 'def'/'class',
                    # não para o primeiro decorator (off-by-one no start_line).
                    decorator_lines = [d.lineno for d in getattr(node, "decorator_list", [])]
                    start = min([node.lineno] + decorator_lines) if decorator_lines else node.lineno
                    end = getattr(node, "end_lineno", None)
                    if end is None:
                        body_ends = [
                            getattr(child, "end_lineno", None) or getattr(child, "lineno", start)
                            for child in ast.walk(node)
                        ]
                        end = max([e for e in body_ends if isinstance(e, int)] or [start])
                    # Fatia inclusiva: lines é 0-based, end é 1-based (end_lineno).
                    block_code = "\n".join(lines[start - 1 : end])

                    relations = []
                    if isinstance(node, ast.ClassDef):
                        bases = [b.id for b in node.bases if isinstance(b, ast.Name)]
                        relations.append(f"type:class | name:{node.name} | bases:{','.join(bases)}")
                    else:
                        relations.append(f"type:function | name:{node.name}")

                    # Detecta chamadas internas para enriquecer o grafo relacional
                    callees = set()
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name):
                            callees.add(sub.func.id)
                    if callees:
                        relations.append(f"calls:{','.join(list(callees)[:5])}")

                    blocks.append({
                        "file_path": str(file_path.relative_to(self.workspace_root)),
                        "start_line": start,
                        "end_line": end,
                        "content": block_code,
                        "relations": relations,
                        "name": getattr(node, "name", "block"),
                    })

            # Se não houver nós de nível superior identificados, indexa em bloco contínuo
            if not blocks and content.strip():
                blocks.append({
                    "file_path": str(file_path.relative_to(self.workspace_root)),
                    "start_line": 1,
                    "end_line": len(lines),
                    "content": content[:3000],
                    "relations": ["type:raw_file"],
                    "name": file_path.name,
                })

        except Exception as e:
            logger.debug(f"Não foi possível extrair AST completo de {file_path}: {e}")
        return blocks

    def _extract_js_blocks(self, file_path: Path) -> List[Dict[str, Any]]:
        """Extrai componentes, hooks e funções de arquivos JavaScript/TypeScript."""
        blocks = []
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
            lines = content.splitlines()
            # macOS resolve /etc -> /private/etc; quando o arquivo estiver fora
            # da raiz do workspace, degrada para o basename em vez de estourar.
            try:
                rel_path = str(file_path.resolve().relative_to(self.workspace_root.resolve()))
            except ValueError:
                rel_path = file_path.name

            # Detecta declarações de funções, componentes React, classes e hooks (incluindo indentados)
            pattern = re.compile(
                r"^\s*(?:export\s+)?(?:async\s+)?(?:function\s+([A-Za-z0-9_]+)|(?:const|let|var)\s+([A-Za-z0-9_]+)\s*=\s*(?:async\s*)?(?:function|\([^)]*\)|[A-Za-z0-9_]+|\(\))\s*=>?|class\s+([A-Za-z0-9_]+))",
                re.MULTILINE,
            )

            matches = list(pattern.finditer(content))
            if not matches:
                # Sem declarações explícitas: chunking adaptativo (linhas e chars).
                return self._chunk_lexical_blocks(file_path, lines)

            for idx, match in enumerate(matches):
                func_name = match.group(1) or match.group(2) or match.group(3) or "anonymous"
                start_pos = match.start()
                start_line = content[:start_pos].count("\n") + 1

                if idx + 1 < len(matches):
                    end_pos = matches[idx + 1].start()
                    # end_line 1-based inclusivo da última linha do bloco atual
                    end_line = max(start_line, content[:end_pos].count("\n"))
                else:
                    end_line = len(lines)

                block_lines = lines[start_line - 1 : end_line]
                # Preview com teto duplo (80 linhas / 1800 chars): nenhum
                # snippet pode furar o orçamento cirúrgico de tokens.
                preview_lines: List[str] = []
                preview_chars = 0
                for preview_line in block_lines:
                    projected = preview_chars + (1 if preview_lines else 0) + len(preview_line)
                    if preview_lines and (
                        len(preview_lines) >= 80
                        or projected > MAX_LEXICAL_CHUNK_CHARS
                    ):
                        break
                    preview_lines.append(preview_line)
                    preview_chars = projected
                block_content = "\n".join(preview_lines)[:MAX_LEXICAL_CHUNK_CHARS]
                # Metadado end_line coerente com o conteúdo efetivamente retornado
                reported_end = min(end_line, start_line + len(preview_lines) - 1)
                if reported_end < start_line:
                    reported_end = start_line

                relations = [f"name:{func_name}"]
                if "useEffect" in block_content:
                    relations.append("hook:useEffect")
                if "useState" in block_content:
                    relations.append("hook:useState")
                if "fetch" in block_content or "api" in block_content.lower():
                    relations.append("has_api_call")

                blocks.append({
                    "file_path": rel_path,
                    "start_line": start_line,
                    "end_line": reported_end,
                    "content": block_content,
                    "relations": relations,
                    "name": func_name,
                })

        except Exception as e:
            logger.debug(f"Falha ao extrair blocos JS de {file_path}: {e}")
        return blocks

    # ------------------------------------------------------------------
    # TICKET-HARNESS-41 — extração universal Tree-Sitter (Cactus Needle 3)
    # ------------------------------------------------------------------

    def _ts_language_for(self, file_path: Path) -> Optional[str]:
        """Resolve o nome canônico do grammar pack para a extensão do arquivo."""
        return NEEDLE_LANGUAGE_BY_EXTENSION.get(file_path.suffix.lower())

    def _ts_node_name(self, node: Any) -> Optional[str]:
        """Extrai o nome de um nó de declaração (campo `name` ou fallback por tipo)."""
        name_node = node.child_by_field_name("name")
        if name_node is not None and name_node.text:
            text = name_node.text.decode("utf-8", errors="replace").strip()
            if text:
                return text
        # Dart: method_signature/factory envolvem function_signature com o nome.
        for child in node.children:
            if child.type in (
                "function_signature",
                "constructor_signature",
                "factory_constructor_signature",
                "getter_signature",
                "setter_signature",
            ):
                nested = self._ts_node_name(child)
                if nested:
                    return nested
        # Fallback Kotlin/C-family: primeiro identificador direto nomeado.
        for child in node.children:
            if child.type in (
                "type_identifier",
                "simple_identifier",
                "field_identifier",
                "identifier",
            ) and child.is_named:
                text = child.text.decode("utf-8", errors="replace").strip()
                if text:
                    return text
        return None

    def _ts_block_kind(self, node: Any, in_type_container: bool, language: str) -> Optional[str]:
        """Classifica um nó como bloco Needle 3 (class/function/interface/struct/method)."""
        node_type = node.type
        # JS/TS: const f = () => ... — só o declarador com valor função vira bloco.
        if node_type == "variable_declarator":
            value = node.child_by_field_name("value")
            if value is not None and value.type in (
                "arrow_function",
                "function_expression",
                "generator_function",
            ):
                return "method" if in_type_container else "function"
            return None
        # Go: type X struct {...} / type X interface {...} — o type_spec decide.
        if node_type == "type_spec":
            type_node = node.child_by_field_name("type")
            if type_node is not None:
                if type_node.type == "struct_type":
                    return "struct"
                if type_node.type == "interface_type":
                    return "interface"
            return None
        kind = _TS_KIND_BY_NODE_TYPE.get(node_type)
        if kind is None:
            return None
        # Função dentro de escopo de tipo vira método (paridade Go/Rust/Dart/Java/Kotlin/C#).
        if kind == "function" and in_type_container:
            return "method"
        # Kotlin: interface parseia como class_declaration; o keyword decide.
        if node_type == "class_declaration" and language == "kotlin":
            first = node.children[0] if node.children else None
            if first is not None and not first.is_named and first.text == b"interface":
                return "interface"
        return kind

    def _ts_class_bases(self, node: Any, language: str) -> List[str]:
        """Bases/superclasse de um nó de classe (paridade com ast.Name do caminho stdlib)."""
        # Python: campo `superclasses` (argument_list); só identifiers diretos
        # (KeywordArgument fica aninhado — parity exata com `isinstance(b, ast.Name)`).
        sup = node.child_by_field_name("superclasses")
        if sup is not None:
            return [
                c.text.decode("utf-8", errors="replace")
                for c in sup.children
                if c.type == "identifier" and c.is_named
            ]
        # JS/TS: campo `superclass`.
        sup = node.child_by_field_name("superclass")
        if sup is not None and sup.text:
            text = sup.text.decode("utf-8", errors="replace").strip()
            return [text] if text else []
        # Go: embedded fields diretos em struct/interface.
        if language == "go":
            type_node = node.child_by_field_name("type")
            if type_node is not None and type_node.type in ("struct_type", "interface_type"):
                return [
                    c.text.decode("utf-8", errors="replace")
                    for c in type_node.children
                    if c.type == "type_identifier" and c.is_named
                ]
        return []

    def _ts_callees(self, node: Any) -> List[str]:
        """Callees identifier-only sob o nó (paridade com ast.Call+ast.Name, ordenado)."""
        callees: Set[str] = set()
        stack = [node]
        while stack:
            current = stack.pop()
            if current.type in ("call", "call_expression", "method_invocation"):
                fn = current.child_by_field_name("function") or current.child_by_field_name("name")
                if fn is not None and fn.type in ("identifier", "type_identifier") and fn.text:
                    callees.add(fn.text.decode("utf-8", errors="replace"))
            stack.extend(current.children)
        return sorted(callees)

    def _ts_build_block(
        self,
        node: Any,
        span_node: Any,
        kind: str,
        file_path: Path,
        rel_path: str,
        lines: List[str],
        language: str,
        max_content_lines: Optional[int],
    ) -> Optional[Dict[str, Any]]:
        """Monta o dict de bloco no MESMO schema do caminho stdlib (sem mutar contrato)."""
        name = self._ts_node_name(node)
        if not name:
            return None
        # Dart: assinatura sem corpo — o corpo é o sibling `function_body`.
        end_point = node.end_point
        if language == "dart":
            sibling = node.next_sibling
            if sibling is not None and sibling.type.endswith("function_body") and sibling.end_point:
                end_point = sibling.end_point
        start_line = span_node.start_point.row + 1
        # end_point é 1 byte após o último byte: col>0 => última linha = row+1.
        end_line = end_point.row + (1 if end_point.column > 0 else 0)
        if end_line < start_line:
            end_line = start_line
        block_lines = lines[start_line - 1 : end_line]
        if max_content_lines is not None and len(block_lines) > max_content_lines:
            block_lines = block_lines[:max_content_lines]
            end_line = start_line + len(block_lines) - 1
        content = "\n".join(block_lines)
        if not content.strip():
            return None

        relations: List[str] = []
        if kind == "class":
            bases = self._ts_class_bases(node, language)
            relations.append(f"type:class | name:{name} | bases:{','.join(bases)}")
        elif kind == "function":
            relations.append(f"type:function | name:{name}")
        else:
            relations.append(f"type:{kind} | name:{name}")

        callees = self._ts_callees(node)
        if callees:
            relations.append(f"calls:{','.join(callees[:5])}")

        # Enriquecimento de hooks/API preservado do caminho regex JS legado.
        if language in _JS_FAMILY_LANGUAGES:
            if "useEffect" in content:
                relations.append("hook:useEffect")
            if "useState" in content:
                relations.append("hook:useState")
            if "fetch" in content or "api" in content.lower():
                relations.append("has_api_call")

        return {
            "file_path": rel_path,
            "start_line": start_line,
            "end_line": end_line,
            "content": content,
            "relations": relations,
            "name": name,
        }

    def _extract_ts_blocks(self, file_path: Path) -> List[Dict[str, Any]]:
        """Extração universal multi-linguagem via Tree-Sitter (Cactus Needle 3).

        Suporta Python, JS/JSX/TS/TSX, Go, Rust, Dart, Java, Kotlin e C# com os
        mesmos identificadores relacionais do caminho stdlib (`type:class`,
        `type:function`, `bases:`, `calls:`). Python mantém paridade estrita de
        nível superior (sem métodos avulsos) com `_extract_ast_blocks`.
        Retorna [] em qualquer falha (gramática ausente, parse vazio, I/O) para
        que `_extract_blocks_for_file` degrade graciosamente sem exceção.
        """
        try:
            language = self._ts_language_for(file_path)
            if language is None:
                return []
            parser = TreeSitterGuard.get_parser(language)
            if parser is None:
                return []
            raw = file_path.read_bytes()
            tree = parser.parse(raw)
            if tree is None or tree.root_node is None:
                return []
            lines = raw.decode("utf-8", errors="replace").splitlines()
            rel_path = str(file_path.relative_to(self.workspace_root))
            blocks: List[Dict[str, Any]] = []

            if language == "python":
                # Paridade com ast.iter_child_nodes(tree): só nível de módulo,
                # com unwrap de decorated_definition para incluir decorators.
                for node in tree.root_node.children:
                    target = node
                    span = node
                    if node.type == "decorated_definition":
                        target = next(
                            (
                                c
                                for c in node.children
                                if c.type in ("class_definition", "function_definition")
                            ),
                            None,
                        )
                        if target is None:
                            continue
                    elif node.type not in ("class_definition", "function_definition"):
                        continue
                    # Literal inline (sem variável `kind`): evita que mypy
                    # herde "str" desta branch e reprove a reatribuição
                    # `str | None` do walk profundo (linha ~521).
                    blk = self._ts_build_block(
                        target,
                        span,
                        "class" if target.type == "class_definition" else "function",
                        file_path,
                        rel_path,
                        lines,
                        language,
                        None,
                    )
                    if blk is not None:
                        blocks.append(blk)
                return blocks

            # Walk profundo (demais linguagens): métodos/arrow-functions aninhados
            # são blocos próprios; containers de tipo promovem função -> method.
            max_content_lines = 120
            seen: Set[Tuple[str, int]] = set()
            stack: List[Tuple[Any, bool]] = [(tree.root_node, False)]
            visited = 0
            while stack:
                node, in_type = stack.pop()
                visited += 1
                if visited > MAX_TS_VISITED_NODES:
                    logger.debug(
                        "Needle3: teto de nós Tree-Sitter atingido em %s — walk truncado.",
                        rel_path,
                    )
                    break
                container = in_type
                kind = self._ts_block_kind(node, in_type, language)
                if kind is not None:
                    blk = self._ts_build_block(
                        node,
                        node,
                        kind,
                        file_path,
                        rel_path,
                        lines,
                        language,
                        max_content_lines,
                    )
                    if blk is not None and (blk["name"], blk["start_line"]) not in seen:
                        seen.add((blk["name"], blk["start_line"]))
                        blocks.append(blk)
                        if len(blocks) >= MAX_TS_BLOCKS_PER_FILE:
                            break
                    if kind in _TS_CONTAINER_KINDS:
                        container = True
                    elif kind in ("function", "method"):
                        # Função aninhada dentro de função volta a ser função.
                        container = False
                if node.type == "impl_item":
                    # impl Rust não vira bloco (evita duplicar o struct), só escopo.
                    container = True
                for child in reversed(node.children):
                    stack.append((child, container))
            return blocks
        except Exception as e:
            logger.debug(f"Tree-Sitter indisponível para {file_path}: {e}")
            return []

    def _lexical_blocks(self, file_path: Path) -> List[Dict[str, Any]]:
        """Fallback léxico: quebra arquivos sem AST em chunks adaptativos."""
        blocks: List[Dict[str, Any]] = []
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
            lines = content.splitlines()
            blocks = self._chunk_lexical_blocks(file_path, lines)
        except Exception as e:
            logger.debug(f"Falha no fallback léxico de {file_path}: {e}")
        return blocks

    def _chunk_lexical_blocks(
        self, file_path: Path, lines: List[str]
    ) -> List[Dict[str, Any]]:
        """Fatia ``lines`` respeitando o teto duplo de linhas e caracteres.

        Um bloco é fechado quando a próxima linha ultrapassaria
        ``MAX_LEXICAL_CHUNK_LINES`` linhas ou ``MAX_LEXICAL_CHUNK_CHARS``
        caracteres. Uma linha isolada maior que o teto de caracteres (JS
        minificado / JSON compacto) é fatiada em janelas de no máximo
        ``MAX_LEXICAL_CHUNK_CHARS``, preservando o número da linha original.
        """
        blocks: List[Dict[str, Any]] = []
        try:
            rel_path = str(file_path.relative_to(self.workspace_root))
        except ValueError:
            rel_path = str(file_path)
        chunk: List[str] = []
        chunk_start = 1
        chunk_chars = 0

        def flush(end_line: int) -> None:
            nonlocal chunk, chunk_chars
            if not chunk:
                return
            blocks.append({
                "file_path": rel_path,
                "start_line": chunk_start,
                "end_line": max(chunk_start, end_line),
                "content": "\n".join(chunk),
                "relations": [f"file:{file_path.name}"],
                "name": file_path.name,
            })
            chunk = []
            chunk_chars = 0

        for index, line in enumerate(lines, start=1):
            if len(line) > MAX_LEXICAL_CHUNK_CHARS:
                # Payload denso em uma única linha: fecha o bloco pendente e
                # emite janelas de caracteres da mesma linha física.
                flush(index - 1)
                for offset in range(0, len(line), MAX_LEXICAL_CHUNK_CHARS):
                    blocks.append({
                        "file_path": rel_path,
                        "start_line": index,
                        "end_line": index,
                        "content": line[offset : offset + MAX_LEXICAL_CHUNK_CHARS],
                        "relations": [f"file:{file_path.name}"],
                        "name": file_path.name,
                    })
                continue

            projected_chars = chunk_chars + (1 if chunk else 0) + len(line)
            if chunk and (
                len(chunk) + 1 > MAX_LEXICAL_CHUNK_LINES
                or projected_chars > MAX_LEXICAL_CHUNK_CHARS
            ):
                flush(index - 1)
                projected_chars = len(line)

            if not chunk:
                chunk_start = index
            chunk.append(line)
            chunk_chars = projected_chars

        flush(len(lines))
        return blocks

    def _indexed_file_symbols(
        self, file_path: Path
    ) -> Tuple[List[Dict[str, Any]], List[Set[str]]]:
        """SymbolIndex do arquivo: blocos AST + token sets com cache mtime/size.

        TICKET-SGA-04 — Reaproveita entre buscas consecutivas o trabalho de
        leitura, parse e tokenização de arquivos INALTERADOS: a chave do cache é
        ``(caminho, st_mtime_ns, st_size)``, então qualquer edição invalida a
        entrada de forma transparente (sem re-varredura completa do disco).

        Retorna cópias estruturais defensivas dos blocos: o cache é global e
        compartilhado entre buscas/threads, logo nenhum chamador pode alterar a
        entrada armazenada. Arquivos acima de ``MAX_INDEX_FILE_BYTES`` retornam
        ``([], [])`` com aviso único (guardrail de memória).
        """
        key = file_stat_key(file_path)
        if key is None:
            return [], []

        cached = get_file_index(key)
        if cached is not None:
            cached_blocks, cached_token_sets = cached
            return self._copy_index_entry(cached_blocks, cached_token_sets)

        # Miss: extrai e tokeniza uma única vez, depois persiste o índice.
        blocks = self._extract_blocks_for_file(file_path)
        token_sets: List[Set[str]] = [
            set(self.tokenize(f"{b['name']} {' '.join(b['relations'])} {b['content']}"))
            for b in blocks
        ]

        # Estimativa de custo de memória (guardrail de orçamento do LRU):
        # conteúdo dos blocos + caracteres dos tokens (objeto Python ~50 B/cabeça).
        content_bytes = sum(len(str(b.get("content", ""))) for b in blocks)
        token_chars = sum(len(tok) for ts in token_sets for tok in ts)
        token_count = sum(len(ts) for ts in token_sets)
        size_estimate = content_bytes + token_chars + 50 * token_count

        set_file_index(key, (blocks, token_sets), size_bytes=size_estimate)
        return self._copy_index_entry(blocks, token_sets)

    @staticmethod
    def _copy_index_entry(
        blocks: List[Dict[str, Any]], token_sets: List[Set[str]]
    ) -> Tuple[List[Dict[str, Any]], List[Set[str]]]:
        """Cópia defensiva (shallow) — blocos e token sets são tratados como imutáveis."""
        return (
            [{**b, "relations": list(b["relations"])} for b in blocks],
            list(token_sets),
        )

    def _extract_blocks_for_file(self, file_path: Path) -> List[Dict[str, Any]]:
        """Despacha a extração com fallback gracioso por família (sem exceção).

        Prioridade por família:
        - Python (.py/.pyi): stdlib `ast` (memory-safe, primeira classe). NUNCA
          Tree-Sitter — ver _ts_extract_enabled() (bug de memória no binding C).
        - JS/TS/TSX: regex legada `_extract_js_blocks` (memory-safe) enquanto o
          gate TS estiver desligado; Tree-Sitter quando NEEDLE_TS_EXTRACT=1.
        - Go/Rust/Dart/Java/Kotlin/C#: Tree-Sitter quando o gate está ligado;
          chunks léxicos quando desligado (sem alternativa stdlib).
        - Fallback final: chunks léxicos de 50 linhas.
        """
        # TICKET-SGA-04 — Guardrail de I/O: nunca parsear/indexar arquivo acima
        # do teto individual (2 MB); aviso único já emitido por file_size_allowed.
        if not file_size_allowed(file_path, purpose="extracao de AST"):
            return []
        suffix = file_path.suffix.lower()
        # Python: sempre stdlib ast (ver _ts_extract_enabled() — bug no binding C).
        if suffix in PY_FALLBACK_EXTENSIONS:
            return self._extract_ast_blocks(file_path)
        if _ts_extract_enabled() and suffix in TS_EXTRACT_EXTENSIONS:
            blocks = self._extract_ts_blocks(file_path)
            if blocks:
                return blocks
        if suffix in JS_FALLBACK_EXTENSIONS:
            return self._extract_js_blocks(file_path)
        return self._lexical_blocks(file_path)

    def _find_candidate_files(
        self,
        scope: Optional[List[str]] = None,
        exclude_patterns: Optional[Sequence[str]] = None,
        max_depth: Optional[int] = None,
        deadline: Optional[float] = None,
    ) -> List[Path]:
        """Localiza arquivos relevantes no escopo do projeto (teto duplo de fila).

        Código-fonte e docs/dados são coletados em filas separadas: a fila
        primária (código) consome até ``MAX_CANDIDATE_FILES`` antes que
        qualquer documento/JSON entre no corte. Artefatos derivados
        universais (bundles, source maps) são descartados.

        Exclusões adicionais (TICKET-SGA-05/16c): ``exclude_patterns``
        (explícitos do chamador) somados ao ``.cirurgicignore`` da raiz do
        workspace e ao ignore global do usuário — é por aí que regras
        particulares de ambiente entram, sem hardcoding.
        ``max_depth`` (None = ilimitado) corta a árvore de diretórios em
        ``max_depth`` níveis abaixo de cada alvo de escopo.

        TICKET-SGA-16a: com repositório git real, a camada ``.gitignore``
        (negação, ancoragem, ``**`` e arquivos aninhados) também poda o walk,
        em paridade com a rota léxica. A camada é aditiva e desligável por
        ``CIRURGIC_USE_GITIGNORE=0``; sem git/repositório ela não é aplicada.
        ``scope`` explícito para dentro de subtree ignorado fura apenas essa
        camada — builtins e ``.cirurgicignore`` continuam valendo.

        TICKET-SGA-16b: ``deadline`` é um instante ABSOLUTO e monotônico
        (``time.perf_counter() + timeout_s``). Vencido, a coleta para e o que
        já entrou nas filas é devolvido como resultado parcial, com a lane
        ``walk_deadline`` registrada. O relógio é lido no máximo uma vez por
        diretório e uma a cada ``WALK_DEADLINE_CHECK_EVERY`` candidatos —
        nunca por arquivo. ``deadline=None`` preserva o comportamento legado.
        """
        primary: List[Path] = []
        secondary: List[Path] = []
        self.candidates_truncated = False
        # Diagnóstico de deadline não vaza entre chamadas do mesmo engine.
        self.walk_deadline_hit = False
        self.walk_dirs_scanned = 0
        self.last_degraded_lanes = [
            lane for lane in self.last_degraded_lanes if lane != WALK_DEADLINE_LANE
        ]
        self.last_warnings = [
            warning for warning in self.last_warnings if warning != WALK_DEADLINE_WARNING
        ]
        if deadline is not None and _deadline_remaining(deadline) <= 0:
            # Orçamento já esgotado: retorno imediato sem tocar o filesystem.
            self._record_walk_deadline()
            self.last_exclusion_layers = exclusion_layer_names(gitignore_applied=False)
            self.candidates_found = 0
            return []

        if scope:
            target_dirs: List[Path] = []
            for item in scope:
                candidate = Path(item).expanduser()
                if not candidate.is_absolute():
                    candidate = self.workspace_root / candidate
                # TICKET-SGA-03: contenção canônica — '..'/symlink/absoluto
                # fora da sandbox viram SandboxViolationError explícita.
                target_dirs.append(
                    ensure_within_allowed_roots(
                        candidate, self.allowed_roots, context=f"scope '{item}'"
                    )
                )
        else:
            target_dirs = [self.workspace_root]

        ignored_dirs = UNIVERSAL_EXCLUDED_DIRS
        # Flags das camadas aditivas (TICKET-SGA-16a/16c). Lidas uma única vez
        # por descoberta e reaproveitadas no merge (SGA-23 item 3).
        workspace_patterns = load_cirurgicignore(self.workspace_root)
        global_patterns = load_global_ignore()
        extra_patterns = merge_exclude_patterns(
            exclude_patterns,
            self.workspace_root,
            workspace_ignore=workspace_patterns,
            global_ignore=global_patterns,
        )
        explicit_normalized: List[str] = []
        for item in exclude_patterns or ():
            normalized = normalize_ignore_pattern(str(item))
            if normalized:
                explicit_normalized.append(normalized)

        def relative(candidate: Path) -> str:
            try:
                return str(candidate.relative_to(self.workspace_root))
            except ValueError:
                return str(candidate)

        def relative_posix(candidate: Path) -> str:
            return relative(candidate).replace("\\", "/")

        # Camada .gitignore (TICKET-SGA-16a): só é aplicada quando o git real
        # confirma um worktree. Qualquer falha retorna None e a busca segue com
        # as demais camadas (fallback que nunca over-exclui). O deadline do
        # walk (16b) limita probe e listagem ao tempo restante.
        gitignore_index: Optional[GitIgnoreIndex] = (
            load_gitignore_index(self.workspace_root, deadline=deadline)
            if gitignore_layer_enabled()
            else None
        )
        self.last_exclusion_layers = exclusion_layer_names(
            gitignore_applied=gitignore_index is not None,
            workspace_ignore_applied=bool(workspace_patterns),
            global_ignore_applied=bool(global_patterns),
            explicit_patterns_applied=bool(explicit_normalized),
        )

        # Escape hatch: scope explícito para dentro de subtree ignorado fura SÓ
        # a camada .gitignore (builtins e .cirurgicignore continuam valendo).
        gitignore_exempt_roots: List[str] = []
        if gitignore_index is not None and scope:
            for tdir in target_dirs:
                rel_target = relative_posix(tdir)
                if rel_target not in {"", "."} and gitignore_index.is_ignored(rel_target):
                    gitignore_exempt_roots.append(rel_target)

        def gitignore_hidden(rel_path: str) -> bool:
            if gitignore_index is None:
                return False
            for exempt_root in gitignore_exempt_roots:
                if rel_path == exempt_root or rel_path.startswith(exempt_root + "/"):
                    return False
            return gitignore_index.is_ignored(rel_path)

        def collect(candidate: Path) -> bool:
            """Enfileira o candidato; retorna False quando o teto primário fecha."""
            rel_path = relative(candidate)
            if gitignore_hidden(rel_path.replace("\\", "/")):
                return True
            if is_ignored_artifact(candidate, rel_path, extra_patterns):
                return True
            bucket = primary if candidate.suffix.lower() in SOURCE_EXTENSIONS else secondary
            if len(bucket) < MAX_CANDIDATE_FILES:
                bucket.append(candidate)
                return True
            self.candidates_truncated = True
            return bucket is not primary

        def deadline_reached() -> bool:
            """Leitura barata do relógio, apenas quando há deadline."""
            return deadline is not None and _deadline_remaining(deadline) <= 0

        candidates_seen = 0
        for tdir in target_dirs:
            if deadline_reached():
                self._record_walk_deadline()
                break
            if not tdir.exists():
                continue
            if tdir.is_file():
                # Alvo explícito de arquivo: incluído independentemente de
                # profundidade (paridade com o `--max-depth` do ripgrep).
                collect(tdir)
                continue
            for root, dirs, files in os.walk(tdir):
                # TICKET-SGA-16b — uma única leitura de relógio por diretório,
                # antes de podar `dirs` e enfileirar `files`.
                if deadline_reached():
                    self._record_walk_deadline()
                    break
                self.walk_dirs_scanned += 1
                try:
                    level = len(Path(root).relative_to(tdir).parts)
                except ValueError:
                    level = 0
                # Arquivos deste nível ficam em `level + 1` abaixo do alvo.
                within_depth = max_depth is None or (level + 1) <= max_depth
                if not within_depth:
                    dirs[:] = []
                    continue
                dirs[:] = sorted(
                    d
                    for d in dirs
                    if d not in ignored_dirs
                    and not path_is_excluded(relative(Path(root) / d), extra_patterns)
                    and not gitignore_hidden(relative_posix(Path(root) / d))
                )
                for f in sorted(files):
                    if not f.endswith(tuple(ALLOWED_EXTENSIONS)):
                        continue
                    candidates_seen += 1
                    # Amostragem por candidato (N em 32..128): nunca por arquivo.
                    if (
                        candidates_seen % WALK_DEADLINE_CHECK_EVERY == 0
                        and deadline_reached()
                    ):
                        self._record_walk_deadline()
                        break
                    if not collect(Path(root) / f):
                        # Quota de código esgotada: docs/dados não podem mais
                        # entrar no corte, então o walk pode parar.
                        logger.warning(
                            "Needle3: teto de %d candidatos atingido em %s — "
                            "restringa `scope` para busca cirúrgica.",
                            MAX_CANDIDATE_FILES,
                            tdir,
                        )
                        selected = primary[:MAX_CANDIDATE_FILES]
                        self.candidates_found = len(selected)
                        return selected
                if self.walk_deadline_hit:
                    break
            if self.walk_deadline_hit:
                break

        selected = primary[:MAX_CANDIDATE_FILES]
        remaining = MAX_CANDIDATE_FILES - len(selected)
        if remaining > 0:
            selected.extend(secondary[:remaining])
        elif secondary:
            self.candidates_truncated = True

        self.candidates_found = len(selected)
        return selected

    def _record_walk_deadline(self) -> None:
        """Registra resultado parcial por deadline (lane + aviso, idempotente).

        TICKET-SGA-16b: mantém o que já entrou nas filas, marca a lane
        ``walk_deadline`` em ``last_degraded_lanes`` e um aviso legível em
        ``last_warnings``. Nunca descarta candidatos nem inventa exclusão.
        """
        self.walk_deadline_hit = True
        if WALK_DEADLINE_LANE not in self.last_degraded_lanes:
            self.last_degraded_lanes.append(WALK_DEADLINE_LANE)
        if WALK_DEADLINE_WARNING not in self.last_warnings:
            self.last_warnings.append(WALK_DEADLINE_WARNING)

    def applied_exclusion_layers(self) -> Tuple[str, ...]:
        """Nomes das camadas aditivas aplicadas na última descoberta de candidatos.

        Função pura sobre o estado registrado (sem I/O): ``builtins`` sempre;
        ``workspace_ignore``/``global_ignore``/``explicit_patterns`` quando
        havia padrões efetivos; ``gitignore`` quando a listagem do git foi
        aplicada. Serve para diagnóstico e para publicação a jusante sem
        alterar o contrato MCP (TICKET-SGA-16a/16c).
        """
        return tuple(self.last_exclusion_layers)

    async def search(self, query: Needle3Query) -> Needle3Response:
        """Executa a busca fora do event loop (worker thread do asyncio)."""
        response, _warnings, _degraded = await self.search_with_diagnostics(query)
        return response

    async def search_with_diagnostics(
        self, query: Needle3Query
    ) -> Tuple[Needle3Response, List[str], List[str]]:
        """Busca com diagnósticos de resiliência: (resposta, warnings, lanes degradadas).

        TICKET-SGA-03: a lane AST não pode falhar em silêncio — I/O errors em
        um candidato degradam a busca (status parcial) em vez de derrubar a
        busca inteira ou retornar sucesso vazio sem explicação.
        """
        return await asyncio.to_thread(self._search_blocking, query)

    def _search_blocking(
        self, query: Needle3Query
    ) -> Tuple[Needle3Response, List[str], List[str]]:
        """Corpo síncrono da busca relacional (roda em thread, não no event loop).

        Retorna ``(resposta, warnings, degraded_lanes)`` — TICKET-SGA-03: o
        diagnóstico de resiliência é explícito, nunca um sucesso vazio
        silencioso quando a extração AST falhou parcialmente.
        """
        start_time = time.perf_counter()
        self._last_search_thread_ident = threading.get_ident()
        warnings: List[str] = []
        degraded_lanes: List[str] = []

        # Stopwords bilíngues com fallback seguro (nunca query vazia).
        raw_query_tokens = self.tokenize(query.query)
        substantive = [t for t in raw_query_tokens if t not in STOPWORDS]
        query_tokens = set(substantive or raw_query_tokens)

        # TICKET-SGA-16b — deadline interno do walk. O campo timeout_s é do
        # schema (Túlio); lido por getattr para não quebrar enquanto ausente.
        deadline = deadline_from_timeout(getattr(query, "timeout_s", None))
        files = self._find_candidate_files(
            query.scope,
            exclude_patterns=query.exclude_patterns,
            max_depth=query.max_depth,
            deadline=deadline,
        )
        if self.walk_deadline_hit:
            degraded_lanes.append(WALK_DEADLINE_LANE)
            warnings.append(WALK_DEADLINE_WARNING)

        # TICKET-SGA-04 — SymbolIndex cacheado por mtime/size: em workspace
        # estável não há re-parse nem re-tokenização; só a varredura de
        # candidatos e o scoring rodam de novo (buscas consecutivas ultrarrápidas).
        all_blocks: List[Dict[str, Any]] = []
        block_token_sets: List[Set[str]] = []
        extraction_failures = 0
        files_extracted = 0
        for f in files:
            # TICKET-SGA-22b: o walk pode terminar dentro do prazo e ainda assim
            # a extração AST consume o tempo restante na thread worker. Checar
            # o deadline a cada N arquivos (mesma amostragem barata do walk)
            # interrompe a extração e preserva os blocos já obtidos.
            if (
                deadline is not None
                and files_extracted % WALK_DEADLINE_CHECK_EVERY == 0
                and _deadline_remaining(deadline) <= 0
            ):
                self._record_walk_deadline()
                break
            # TICKET-SGA-03: I/O error em um arquivo candidato degrada a lane
            # AST (warning explícito), mas não derruba a busca dos demais.
            try:
                blocks, token_sets = self._indexed_file_symbols(f)
                all_blocks.extend(blocks)
                block_token_sets.extend(token_sets)
            except OSError as io_err:
                extraction_failures += 1
                logger.warning("Needle3: falha de I/O extraindo %s: %s", f, io_err)
            files_extracted += 1
        if self.walk_deadline_hit:
            degraded_lanes.append(WALK_DEADLINE_LANE)
            warnings.append(WALK_DEADLINE_WARNING)
        if extraction_failures:
            degraded_lanes.append("needle_ast")
            warnings.append(
                f"{extraction_failures} candidate file(s) failed AST extraction "
                f"with I/O errors; results may be incomplete."
            )

        # IDF intra-busca sobre o universo dos blocos candidatos:
        #   idf(t) = ln(1 + (N - df(t) + 0.5) / (df(t) + 0.5))
        # Termos onipresentes (``self``, ``return``) perdem peso; identificadores
        # raros dominam o score. N = len(all_blocks) (blocos candidatos da busca).
        total_blocks = len(all_blocks)
        idf_by_token: Dict[str, float] = {}
        for token in query_tokens:
            df = sum(1 for block_tokens in block_token_sets if token in block_tokens)
            idf_by_token[token] = math.log(
                1.0 + (total_blocks - df + 0.5) / (df + 0.5)
            )
        total_idf = sum(idf_by_token.values()) or 1.0

        # Pontua relevância dos blocos
        scored_blocks: List[Tuple[float, Dict[str, Any]]] = []
        for blk, blk_tokens in zip(all_blocks, block_token_sets):
            if not blk_tokens:
                continue

            matches = query_tokens.intersection(blk_tokens)
            if not matches:
                continue

            matched_idf = sum(idf_by_token[token] for token in matches)
            score = matched_idf / total_idf
            # Bônus se o nome do bloco/função/classe coincidir (inclui as
            # sub-partes camelCase/snake_case emitidas por tokenize).
            name_tokens = set(self.tokenize(blk["name"]))
            name_matches = query_tokens.intersection(name_tokens)
            if name_matches:
                score += 0.5 * (len(name_matches) / max(1, len(query_tokens)))

            score = min(1.0, round(score, 4))
            scored_blocks.append((score, blk))

        # Ordena por relevância decrescente. Desempate determinístico: o bloco
        # cujo NOME (função/classe) cobre mais termos da query vence — evita
        # que um fallback raw_file com muito texto empate com o símbolo real.
        def _name_hits(block: Dict[str, Any]) -> int:
            return len(query_tokens.intersection(set(self.tokenize(block["name"]))))

        scored_blocks.sort(key=lambda x: (x[0], _name_hits(x[1])), reverse=True)

        selected_snippets: List[Needle3Snippet] = []
        current_tokens = 0
        # Orçamento rígido: o primeiro snippet NÃO pode furar max_tokens.
        # Antes: `... > max_tokens and selected_snippets` deixava o 1º bloco
        # passar sempre (ex.: 2781 tok com max_tokens=800).
        for score, blk in scored_blocks:
            content = blk["content"]
            est_tokens = self._estimate_tokens(content)
            remaining = query.max_tokens - current_tokens

            if est_tokens > remaining:
                if not selected_snippets and remaining >= 40:
                    max_chars = max(40, int(remaining * CHARS_PER_TOKEN))
                    content = content[:max_chars]
                    est_tokens = self._estimate_tokens(content)
                    if est_tokens > remaining:
                        content = content[: max(40, int(remaining * CHARS_PER_TOKEN))]
                        est_tokens = self._estimate_tokens(content)
                else:
                    break

            if est_tokens > remaining:
                break

            selected_snippets.append(
                Needle3Snippet(
                    file_path=blk["file_path"],
                    start_line=blk["start_line"],
                    end_line=blk["end_line"],
                    content=content,
                    relevance_score=score,
                    relations=blk["relations"],
                )
            )
            current_tokens += est_tokens

            if current_tokens >= query.max_tokens:
                break

        latency_ms = (time.perf_counter() - start_time) * 1000.0

        if self.candidates_truncated:
            logger.warning(
                "Needle3: resultados truncados (%d candidatos, teto=%d).",
                self.candidates_found,
                MAX_CANDIDATE_FILES,
            )
            warnings.append(
                f"candidates truncated at {MAX_CANDIDATE_FILES} files "
                f"({self.candidates_found} found); narrow `scope` for full recall."
            )

        # TICKET-SGA-03 — alerta de orçamento insuficiente: havia arquivos
        # candidatos relevantes, mas o teto rígido de max_tokens não coube
        # nenhum snippet. Nunca é sucesso silencioso: warning explícito.
        if self.candidates_found > 0 and not selected_snippets and scored_blocks:
            warnings.append(
                f"Token budget max_tokens={query.max_tokens} was too small to fit "
                f"any snippet; 0 snippets included from {self.candidates_found} "
                f"matching files."
            )

        # Economia real: tokens selecionados vs. todos os blocos candidatos indexados.
        total_available_tokens = sum(
            self._estimate_tokens(b["content"]) for b in all_blocks
        )
        if total_available_tokens > 0:
            token_savings_pct = round(
                max(0.0, min(100.0, (1.0 - current_tokens / total_available_tokens) * 100.0)),
                2,
            )
        else:
            token_savings_pct = 0.0

        self.last_warnings = list(warnings)
        self.last_degraded_lanes = list(degraded_lanes)

        response_kwargs: Dict[str, Any] = dict(
            snippets=selected_snippets,
            total_tokens=current_tokens,
            query_latency_ms=round(latency_ms, 2),
            token_savings_pct=token_savings_pct,
        )
        # TICKET-SGA-03: campos de diagnóstico no schema (Túlio) — preenchidos
        # apenas quando expostos pelo modelo, para não acoplar o import.
        if "warnings" in getattr(Needle3Response, "model_fields", {}):
            response_kwargs["warnings"] = warnings
        if "degraded_lanes" in getattr(Needle3Response, "model_fields", {}):
            response_kwargs["degraded_lanes"] = degraded_lanes

        return Needle3Response(**response_kwargs), warnings, degraded_lanes
