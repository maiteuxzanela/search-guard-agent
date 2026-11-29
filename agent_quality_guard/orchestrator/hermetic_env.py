"""Ambiente hermético por execução para as suítes auditadas pelo quality gate.

Motivação (TICKET-SGA-15): o guard herdava ``HOME``/``XDG_*`` do hospedeiro e
apenas trocava ``TMPDIR``. Num hospedeiro cujo ``XDG_STATE_HOME`` aponta para um
ponto somente-leitura dentro do sandbox (ex.: ``/mnt`` num ``bwrap --ro-bind``),
a suíte auditada falhava ao gravar o próprio estado — e o guard reprovava um
repositório cuja suíte é limpa. O ambiente da suíte precisa ser uma propriedade
da execução do guard, não do hospedeiro.

Contrato:
  * cada execução recebe uma raiz própria (``mkdtemp``) sob o diretório
    temporário recebido, com ``home/``, ``config/``, ``data/``, ``state/``,
    ``runtime/`` e ``tmp/``, todos ``0700``;
  * ``HOME``, ``XDG_CONFIG_HOME``, ``XDG_DATA_HOME``, ``XDG_STATE_HOME``,
    ``XDG_RUNTIME_DIR`` e ``TMPDIR`` apontam para os subdiretórios da execução;
    ``XDG_RUNTIME_DIR`` nunca é herdado nem compartilhado;
  * ``XDG_CACHE_HOME`` aponta para um cache PERSISTENTE próprio do guard
    (``<estado padrão>/hermetic-cache``), porque gramática compilada é cache de
    ferramenta, não dado do usuário — é o ÚNICO diretório compartilhado entre
    execuções;
  * variáveis de caminho do hospedeiro (``XDG_*``, ``HOME``, ``DREAMS_*``,
    ``OPENCODE_*``, ``OPENBOT_*``, ``PWD``/``OLDPWD``) são removidas do
    ambiente herdado;
  * o ``rg`` é resolvido pela função real do repositório ainda no processo pai
    (HOME do hospedeiro intacto) e injetado em ``JEV_RG_BINARY``; o diretório do
    binário também entra no ``PATH`` para compatibilidade com versões do
    resolvedor que ainda não leem a variável;
  * o resto do ambiente é preservado (``PATH``, ``LANG``/``LC_*``, ``CI``,
    ``NO_COLOR``/``TERM``, ``JEV_*``, ``CIRURGIC_*`` e o que a stack precisa);
  * a raiz da execução é removida no fim (:func:`cleanup_hermetic_env` ou
    :func:`hermetic_environment`), exceto com ``JEV_KEEP_HERMETIC=1``; o cache
    persistente NUNCA é removido;
  * falha de criação NUNCA é silenciada: levanta :class:`HermeticEnvError` com
    o motivo, e o chamador degrada a execução para ``INCONCLUSIVE``.

Segredos herdados não mudam de comportamento neste ticket: se hoje passam para
a suíte auditada, continuam passando — :func:`inherited_secret_var_names`
apenas LISTA os nomes (nunca os valores) para que o relatório distinga falha de
código de configuração do hospedeiro.
"""

from __future__ import annotations

import os
import re
import shutil
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, Iterator, List, Mapping, Optional, Tuple, Union

#: Chave de ambiente -> subdiretório privado criado na raiz da execução.
#: ``XDG_CACHE_HOME`` fica de fora: é o único caminho persistente do contrato.
ENV_DIRECTORIES: Dict[str, str] = {
    "HOME": "home",
    "XDG_CONFIG_HOME": "config",
    "XDG_DATA_HOME": "data",
    "XDG_STATE_HOME": "state",
    "XDG_RUNTIME_DIR": "runtime",
    "TMPDIR": "tmp",
}

#: Diretório de estado PADRÃO do guard (mesmo de ``score_gate._state_base_dir``).
#: Usado só como âncora do cache persistente de gramática.
DEFAULT_STATE_DIRNAME = "openjev_state"

#: Subdiretório do cache persistente dentro da âncora de estado.
HERMETIC_CACHE_DIRNAME = "hermetic-cache"

#: Override explícito do cache persistente (útil em CI/isolamento de teste).
CACHE_DIR_ENV = "JEV_HERMETIC_CACHE_DIR"

#: ``1`` preserva a raiz da execução para investigação (cleanup desligado).
KEEP_HERMETIC_ENV = "JEV_KEEP_HERMETIC"

#: Prefixos de variáveis que carregam caminho/configuração do app hospedeiro.
HOST_PATH_PREFIXES: tuple[str, ...] = ("XDG_", "DREAMS_", "OPENCODE_", "OPENBOT_")

#: Nomes exatos que apontam para o diretório de trabalho do hospedeiro.
HOST_PATH_NAMES: frozenset[str] = frozenset({"HOME", "PWD", "OLDPWD"})

#: TICKET-SGA-19: caches de toolchain são infraestrutura de ferramenta, não
#: estado da suíte auditada. Ancorados no HOST quando existem, antes de
#: HOME/XDG_* serem substituídos. Nunca recebem valor inventado quando o
#: diretório não existe (evita criar lixo no ambiente do gate).
HOST_TOOLCHAIN_ANCHORS: Dict[str, Tuple[str, ...]] = {
    "CARGO_HOME": (".cargo",),
    "RUSTUP_HOME": (".rustup",),
    "GOPATH": ("go",),
    "GOMODCACHE": ("go", "pkg", "mod"),
    "PUB_CACHE": (".pub-cache",),
    "GRADLE_USER_HOME": (".gradle",),
}

#: Poetry guarda os virtualenvs sob ``$XDG_CACHE_HOME/pypoetry/virtualenvs``;
#: pipenv sob ``$HOME/.local/share/virtualenvs``. Ambos são calculados a partir
#: do HOME/XDG_CACHE_HOME do HOST, antes do isolamento, quando o diretório
#: existir. ``POETRY_VIRTUALENVS_PATH`` explícito tem precedência.
POETRY_VENV_RELATIVE: Tuple[str, ...] = ("pypoetry", "virtualenvs")

#: Heurística de NOME (nunca valor) para segredos herdados a reportar.
_SECRET_NAME_PATTERN = re.compile(
    r"(?:^|_)(?:API_?KEY|KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)(?:$|_)",
    re.IGNORECASE,
)

#: Sufixos que denotam caminho/soquete, não segredo — evitam falso positivo.
_NON_SECRET_SUFFIXES = ("_SOCK", "_PATH", "_DIR", "_HOME", "_FILE", "_URL", "_URI")

_DIRECTORY_MODE = 0o700
_KEEP_TRUTHY = frozenset({"1", "true", "yes", "on"})


class HermeticEnvError(RuntimeError):
    """Falha explícita ao criar o sandbox de ambiente da execução."""


def _is_host_path_variable(name: str) -> bool:
    """``True`` para variáveis de caminho do hospedeiro que não podem passar."""
    return name in HOST_PATH_NAMES or name.startswith(HOST_PATH_PREFIXES)


def _make_private_dir(path: Path) -> None:
    """Cria ``path`` e força modo ``0700`` (o umask pode estreitar ``mkdir``)."""
    path.mkdir(parents=True, exist_ok=False, mode=_DIRECTORY_MODE)
    os.chmod(path, _DIRECTORY_MODE)


def _keep_hermetic(source: Mapping[str, str]) -> bool:
    """``True`` quando ``JEV_KEEP_HERMETIC`` pede para preservar a raiz."""
    return str(source.get(KEEP_HERMETIC_ENV, "")).strip().lower() in _KEEP_TRUTHY


def persistent_cache_dir(base_env: Optional[Mapping[str, str]] = None) -> Path:
    """Resolve e cria o cache persistente de gramática compilada (``0700``).

    A âncora é o estado PADRÃO do guard, ``<tmp>/openjev_state`` — o mesmo valor
    que ``score_gate._state_base_dir()`` devolve sem override. ``JEV_STATE_DIR``
    NÃO é seguido aqui de propósito: ele isola o estado por execução/teste e um
    cache sob ele nasceria frio a cada run, recompilando as gramáticas do
    tree-sitter (regressão de performance). O cache é infraestrutura de
    ferramenta, não estado de homologação.

    ``JEV_HERMETIC_CACHE_DIR`` permite fixar outro caminho absoluto.

    Exemplo:
        >>> import tempfile  # noqa: F401 - exemplo ilustrativo
        >>> path = persistent_cache_dir({"JEV_HERMETIC_CACHE_DIR": "/tmp/x/c"})
        >>> path.name
        'c'
    """
    source: Mapping[str, str] = base_env if base_env is not None else os.environ
    override = str(source.get(CACHE_DIR_ENV, "")).strip()
    cache = (
        Path(override)
        if override
        else Path(tempfile.gettempdir()) / DEFAULT_STATE_DIRNAME / HERMETIC_CACHE_DIRNAME
    )
    cache.mkdir(parents=True, exist_ok=True, mode=_DIRECTORY_MODE)
    os.chmod(cache, _DIRECTORY_MODE)
    return cache


def _resolve_rg_binary() -> Optional[str]:
    """Resolve o ``rg`` pela função REAL do repositório, no processo pai.

    Roda antes do isolamento (HOME do hospedeiro intacto) para que o caminho
    encontrado seja injetado no ambiente da suíte. Qualquer falha de import ou
    de resolução devolve ``None`` — nunca derruba o ciclo por causa do rg.
    """
    try:
        from agent_quality_guard.memory.qmd_search import find_rg_binary  # noqa: PLC0415
    except Exception:  # noqa: BLE001 — resolvedor opcional, fail-soft
        return None
    try:
        found = find_rg_binary()
    except Exception:  # noqa: BLE001 — resolvedor opcional, fail-soft
        return None
    return found if isinstance(found, str) and found.strip() else None


def _inject_rg(env: Dict[str, str]) -> None:
    """Injeta ``JEV_RG_BINARY`` e o diretório do binário no ``PATH``.

    O ``PATH`` garante compatibilidade enquanto o resolvedor do repositório
    ainda não lê ``JEV_RG_BINARY`` (entrega em paralelo); com o resolvedor
    novo, a variável tem precedência.
    """
    rg_binary = _resolve_rg_binary()
    if not rg_binary:
        return
    env["JEV_RG_BINARY"] = rg_binary
    rg_dir = str(Path(rg_binary).parent)
    path_parts = [part for part in env.get("PATH", "").split(os.pathsep) if part]
    if rg_dir not in path_parts:
        env["PATH"] = os.pathsep.join([rg_dir, *path_parts])


def _anchored_host_toolchains(
    source: Mapping[str, str], env: Dict[str, str]
) -> None:
    """Reintroduz caches de toolchain do HOST no ambiente isolado (SGA-19).

    Só reintroduz caminhos que EXISTEM no host. Variables explícitas
    (``CARGO_HOME``, ``GOPATH``, ``POETRY_VIRTUALENVS_PATH``...) têm precedência
    sobre os defaults derivados de HOME/XDG_CACHE_HOME. Colar um caminho que
    não existe daria ao runner uma toolchain vazia e falsamente "instalada".
    """
    home = str(source.get("HOME", "")).strip()
    cache_home = str(source.get("XDG_CACHE_HOME", "")).strip()
    if cache_home and not Path(cache_home).is_absolute():
        cache_home = ""
    if not cache_home and home:
        candidate = Path(home) / ".cache"
        cache_home = str(candidate) if candidate.is_dir() else ""

    for variable, relative in HOST_TOOLCHAIN_ANCHORS.items():
        explicit = str(source.get(variable, "")).strip()
        candidate = (
            Path(explicit)
            if explicit and Path(explicit).is_absolute()
            else (Path(home) / Path(*relative) if home else None)
        )
        if candidate is not None and candidate.is_dir():
            env[variable] = str(candidate)

    poetry = str(source.get("POETRY_VIRTUALENVS_PATH", "")).strip()
    poetry_candidates = (
        [Path(poetry)]
        if poetry and Path(poetry).is_absolute()
        else ([Path(cache_home) / Path(*POETRY_VENV_RELATIVE)] if cache_home else [])
    )
    for candidate in poetry_candidates:
        if candidate.is_dir():
            env["POETRY_VIRTUALENVS_PATH"] = str(candidate)
            break

    # Pipenv: ``WORKON_HOME`` (quando definido no host) já sobrevive ao filtro
    # de variáveis de caminho e aponta para os virtualenvs reais. O default
    # ``$HOME/.local/share/virtualenvs`` é intencionalmente isolado: criar uma
    # âncora inventada faria o runner acreditar numa toolchain inexistente.


def build_hermetic_env(
    tmp_dir: Union[str, Path],
    base_env: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    """Cria o sandbox da execução e devolve o ambiente efetivo da suíte.

    Args:
        tmp_dir: diretório temporário da execução do guard. Uma raiz única é
            criada dentro dele, para que execuções concorrentes não compartilhem
            ``home/`` nem ``runtime/``.
        base_env: ambiente de origem; padrão ``os.environ``.

    Returns:
        Cópia de ``base_env`` sem as variáveis de caminho do hospedeiro, com
        ``HOME``/``XDG_*``/``TMPDIR`` do contrato, ``XDG_CACHE_HOME`` no cache
        persistente e ``JEV_RG_BINARY`` resolvido no processo pai.

    Raises:
        HermeticEnvError: se a raiz ou o cache não puderem ser criados
            (permissão, disco cheio, caminho inválido).

    Exemplo:
        >>> env = build_hermetic_env("/tmp/guard-run")
        >>> env["HOME"].endswith("/home") and env["XDG_RUNTIME_DIR"].endswith("/runtime")
        True
        >>> cleanup_hermetic_env(env)
    """
    source: Mapping[str, str] = base_env if base_env is not None else os.environ
    base = Path(tmp_dir)
    root: Optional[Path] = None
    try:
        base.mkdir(parents=True, exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix="hermetic-", dir=str(base)))
        os.chmod(root, _DIRECTORY_MODE)
        env: Dict[str, str] = {
            name: value
            for name, value in source.items()
            if not _is_host_path_variable(name)
        }
        for variable, directory in ENV_DIRECTORIES.items():
            target = root / directory
            _make_private_dir(target)
            env[variable] = str(target)
        cache_dir = persistent_cache_dir(source)
        env["XDG_CACHE_HOME"] = str(cache_dir)
        # Chamadas aninhadas (guard auditando o próprio guard) herdam a MESMA
        # âncora de cache, mesmo com TMPDIR hermético — o cache não pode
        # depender do temp da execução.
        env[CACHE_DIR_ENV] = str(cache_dir)
        # TICKET-SGA-19: feito DEPOIS do filtro de host, usando apenas o source.
        # HOME/XDG_* da suíte continuam 100% isolados; só caches de toolchain
        # existentes no host são reintroduzidos.
        _anchored_host_toolchains(source, env)
        _inject_rg(env)
    except OSError as exc:
        # TICKET-SGA-21(C): a raiz pode ter sido criada antes da falha. Sem
        # esta limpeza o hermetic-* vazava em /tmp a cada execução reprovada.
        if root is not None:
            shutil.rmtree(root, ignore_errors=True)
        raise HermeticEnvError(
            f"não foi possível criar o ambiente isolado em {base}: {exc}"
        ) from exc
    return env


def effective_env_paths(env: Mapping[str, str]) -> Dict[str, str]:
    """Devolve SÓ os caminhos do contrato, para o relatório estruturado.

    Exemplo:
        >>> paths = effective_env_paths({"HOME": "/x/home", "PATH": "/bin"})
        >>> paths
        {'HOME': '/x/home'}
    """
    keys = (*ENV_DIRECTORIES, "XDG_CACHE_HOME")
    return {key: str(env[key]) for key in keys if key in env}


def cleanup_hermetic_env(
    env: Mapping[str, str], base_env: Optional[Mapping[str, str]] = None
) -> None:
    """Remove a raiz da execução, preservando ``JEV_KEEP_HERMETIC=1``.

    Só remove diretórios com o prefixo ``hermetic-`` (nunca o cache persistente,
    que fica fora da raiz). Best-effort: falha de remoção não derruba o ciclo.

    Exemplo:
        >>> env = build_hermetic_env("/tmp/guard-run")
        >>> cleanup_hermetic_env(env)
    """
    source: Mapping[str, str] = base_env if base_env is not None else os.environ
    if _keep_hermetic(source):
        return
    home = env.get("HOME")
    if not home:
        return
    root = Path(home).parent
    if not root.name.startswith("hermetic-"):
        return
    shutil.rmtree(root, ignore_errors=True)


@contextmanager
def hermetic_environment(
    tmp_dir: Union[str, Path],
    base_env: Optional[Mapping[str, str]] = None,
) -> Iterator[Dict[str, str]]:
    """Context manager: cria o ambiente e SEMPRE limpa a raiz no fim.

    Exemplo:
        >>> with hermetic_environment("/tmp/guard-run") as env:
        ...     env["HOME"].endswith("/home")
        True
    """
    env = build_hermetic_env(tmp_dir, base_env)
    try:
        yield env
    finally:
        cleanup_hermetic_env(env, base_env)


def inherited_secret_var_names(
    base_env: Optional[Mapping[str, str]] = None,
) -> List[str]:
    """Lista NOMES de variáveis com aparência de segredo herdadas do hospedeiro.

    Usado apenas para transparência no relatório: o ticket não altera o
    comportamento atual de repasse. Nunca devolve valores.

    Exemplo:
        >>> inherited_secret_var_names({"OPENAI_API_KEY": "x", "PATH": "/bin"})
        ['OPENAI_API_KEY']
    """
    source: Mapping[str, str] = base_env if base_env is not None else os.environ
    return sorted(
        name
        for name in source
        if _SECRET_NAME_PATTERN.search(name)
        and not name.upper().endswith(_NON_SECRET_SUFFIXES)
    )
