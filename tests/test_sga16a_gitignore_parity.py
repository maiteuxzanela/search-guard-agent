"""TICKET-SGA-16a — Paridade das camadas de exclusão (.gitignore na rota AST).

Testes reais, sem mocks: cada caso cria um repositório git de verdade em
``tmp_path`` (``git init`` + arquivos reais) e exercita o walk do
``LocalNeedleEngine``. A semântica de negação, ancoragem, ``**`` e
``.gitignore`` aninhado é conferida contra o comportamento do próprio git.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
from pathlib import Path
from typing import List

import pytest

from agent_quality_guard.core.schemas import Needle3Query
from agent_quality_guard.memory.local_needle import (
    GITIGNORE_ENV,
    LAYER_BUILTINS,
    LAYER_EXPLICIT_PATTERNS,
    LAYER_GITIGNORE,
    LAYER_WORKSPACE_IGNORE,
    MAX_CANDIDATE_FILES,
    LocalNeedleEngine,
    exclusion_layer_names,
    gitignore_layer_enabled,
    load_gitignore_index,
)

GIT: str = shutil.which("git") or "git"
pytestmark = pytest.mark.skipif(
    shutil.which("git") is None, reason="git ausente no ambiente real"
)


def _git(root: Path, *args: str) -> subprocess.CompletedProcess:
    """Executa git real no repositório temporário (sem mock)."""
    return subprocess.run(
        [GIT, "-C", str(root), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _init_repo(root: Path) -> Path:
    """Cria repositório git real com ``.gitignore`` controlado pelo teste."""
    root.mkdir(parents=True, exist_ok=True)
    result = _git(root, "init", "-q", ".")
    assert result.returncode == 0, result.stderr
    return root


def _write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _relatives(files: List[Path], root: Path) -> set:
    return {path.relative_to(root).as_posix() for path in files}


def _engine(root: Path) -> LocalNeedleEngine:
    return LocalNeedleEngine(workspace_root=str(root))


def test_simple_gitignore_excludes_ignored_directory(tmp_path: Path):
    """Diretório coberto por ``.gitignore`` não entra na fila de candidatos."""
    repo = _init_repo(tmp_path / "repo")
    _write(repo / ".gitignore", "data/\n")
    _write(repo / "data" / "bulk.py", "def bulk_symbol():\n    return 1\n")
    _write(repo / "src" / "app.py", "def bulk_symbol():\n    return 2\n")

    engine = _engine(repo)
    found = _relatives(engine._find_candidate_files(None), repo)

    assert "src/app.py" in found
    assert "data/bulk.py" not in found
    assert found == {"src/app.py"}
    assert LAYER_GITIGNORE in engine.applied_exclusion_layers()


def test_gitignore_negation_reincludes_file(tmp_path: Path):
    """Negação ``!`` é respeitada — nada de over-exclusion silenciosa."""
    repo = _init_repo(tmp_path / "repo")
    _write(repo / ".gitignore", "*.gen.py\n!keep.gen.py\n")
    _write(repo / "discard.gen.py", "VALUE = 1\n")
    _write(repo / "keep.gen.py", "VALUE = 2\n")

    engine = _engine(repo)
    found = _relatives(engine._find_candidate_files(None), repo)

    assert "discard.gen.py" not in found
    assert "keep.gen.py" in found


def test_nested_gitignore_applies_to_subtree(tmp_path: Path):
    """``.gitignore`` aninhado vale apenas no subtree onde mora."""
    repo = _init_repo(tmp_path / "repo")
    _write(repo / ".gitignore", "")
    _write(repo / "pkg" / ".gitignore", "internal/\n")
    _write(repo / "pkg" / "api.py", "def api_entry():\n    return 1\n")
    _write(repo / "pkg" / "internal" / "secret.py", "def hidden_entry():\n    return 1\n")
    _write(repo / "internal" / "root_level.py", "def visible_entry():\n    return 1\n")

    engine = _engine(repo)
    found = _relatives(engine._find_candidate_files(None), repo)

    assert "pkg/api.py" in found
    assert "pkg/internal/secret.py" not in found
    # O mesmo nome fora do subtree com .gitignore aninhado continua elegível.
    assert "internal/root_level.py" in found


def test_anchored_and_double_star_patterns(tmp_path: Path):
    """Ancoragem na raiz (``/nome``) e ``**`` seguem a semântica do git."""
    repo = _init_repo(tmp_path / "repo")
    _write(repo / ".gitignore", "/root_only.py\n**/scratch_*.py\n")
    _write(repo / "root_only.py", "VALUE = 1\n")
    _write(repo / "nested" / "root_only.py", "VALUE = 2\n")
    _write(repo / "a" / "b" / "scratch_tmp.py", "VALUE = 3\n")
    _write(repo / "src" / "keep.py", "VALUE = 4\n")

    engine = _engine(repo)
    found = _relatives(engine._find_candidate_files(None), repo)

    assert "root_only.py" not in found
    assert "nested/root_only.py" in found
    assert "a/b/scratch_tmp.py" not in found
    assert "src/keep.py" in found


def test_layers_are_additive_with_builtins_and_cirurgicignore(tmp_path: Path):
    """Builtins e ``.cirurgicignore`` continuam valendo junto do ``.gitignore``."""
    repo = _init_repo(tmp_path / "repo")
    # Negação sem ignore prévio: git NÃO ignora vendor_lib/.
    _write(repo / ".gitignore", "!vendor_lib/\n")
    _write(repo / ".cirurgicignore", "vendor_lib/\n")
    _write(repo / "vendor_lib" / "code.py", "VALUE = 1\n")
    _write(repo / "node_modules" / "dep.py", "VALUE = 2\n")
    _write(repo / "src" / "app.py", "VALUE = 3\n")

    engine = _engine(repo)
    found = _relatives(engine._find_candidate_files(None), repo)
    layers = engine.applied_exclusion_layers()

    assert found == {"src/app.py"}
    assert LAYER_BUILTINS in layers
    assert LAYER_WORKSPACE_IGNORE in layers
    assert LAYER_GITIGNORE in layers


def test_explicit_scope_pierces_gitignore_layer_only(tmp_path: Path):
    """Scope em subtree ignorado fura só o gitignore; builtins/.cirurgicignore ficam."""
    repo = _init_repo(tmp_path / "repo")
    _write(repo / ".gitignore", "data/\n")
    _write(repo / ".cirurgicignore", "secret.py\n")
    _write(repo / "data" / "inside.py", "VALUE = 1\n")
    _write(repo / "data" / "secret.py", "VALUE = 2\n")
    _write(repo / "data" / "node_modules" / "dep.py", "VALUE = 3\n")

    engine = _engine(repo)
    default_found = _relatives(engine._find_candidate_files(None), repo)
    assert "data/inside.py" not in default_found

    scoped = _relatives(engine._find_candidate_files(["data"]), repo)
    assert "data/inside.py" in scoped
    assert "data/secret.py" not in scoped
    assert "data/node_modules/dep.py" not in scoped


def test_scope_outside_ignored_subtree_keeps_gitignore_layer(tmp_path: Path):
    """Scope comum não desliga a camada para subárvores ignoradas internas."""
    repo = _init_repo(tmp_path / "repo")
    _write(repo / ".gitignore", "src/cache/\n")
    _write(repo / "src" / "app.py", "VALUE = 1\n")
    _write(repo / "src" / "cache" / "blob.py", "VALUE = 2\n")

    engine = _engine(repo)
    found = _relatives(engine._find_candidate_files(["src"]), repo)

    assert found == {"src/app.py"}


def test_workspace_without_git_keeps_previous_behaviour(tmp_path: Path):
    """Sem repositório git, a camada não é aplicada e nada é over-excluído."""
    root = tmp_path / "plain"
    _write(root / "mod.py", "VALUE = 1\n")
    _write(root / "ignored_looking" / "other.py", "VALUE = 2\n")

    engine = _engine(root)
    found = _relatives(engine._find_candidate_files(None), root)

    assert found == {"mod.py", "ignored_looking/other.py"}
    assert engine.applied_exclusion_layers() == (LAYER_BUILTINS,)
    assert load_gitignore_index(root) is None


def test_env_kill_switch_disables_gitignore_layer(tmp_path: Path, monkeypatch):
    """``CIRURGIC_USE_GITIGNORE=0`` é lido por chamada e desliga só a camada."""
    monkeypatch.delenv(GITIGNORE_ENV, raising=False)
    repo = _init_repo(tmp_path / "repo")
    _write(repo / ".gitignore", "data/\n")
    _write(repo / "data" / "bulk.py", "VALUE = 1\n")
    _write(repo / "src" / "app.py", "VALUE = 2\n")

    engine = _engine(repo)
    assert "data/bulk.py" not in _relatives(engine._find_candidate_files(None), repo)
    assert gitignore_layer_enabled()

    monkeypatch.setenv(GITIGNORE_ENV, "0")
    found = _relatives(engine._find_candidate_files(None), repo)
    assert "data/bulk.py" in found
    assert LAYER_GITIGNORE not in engine.applied_exclusion_layers()
    assert not gitignore_layer_enabled()


def test_git_binary_absent_falls_back_without_over_exclusion(
    tmp_path: Path, monkeypatch
):
    """Sem git no PATH, a camada não é aplicada (fallback nunca over-exclui)."""
    repo = _init_repo(tmp_path / "repo")
    _write(repo / ".gitignore", "data/\n")
    _write(repo / "data" / "bulk.py", "VALUE = 1\n")
    _write(repo / "src" / "app.py", "VALUE = 2\n")

    empty_bin = tmp_path / "empty_bin"
    empty_bin.mkdir()
    monkeypatch.setenv("PATH", str(empty_bin))

    engine = _engine(repo)
    found = _relatives(engine._find_candidate_files(None), repo)

    assert "data/bulk.py" in found
    assert LAYER_GITIGNORE not in engine.applied_exclusion_layers()
    assert os.environ["PATH"] == str(empty_bin)


def test_ignored_tool_code_does_not_truncate_primary_queue(tmp_path: Path):
    """Fila primária não é consumida por código de ferramenta ignorado."""
    repo = _init_repo(tmp_path / "repo")
    _write(repo / ".gitignore", "aaa_generated/\n")
    for index in range(MAX_CANDIDATE_FILES + 20):
        _write(repo / "aaa_generated" / f"gen_{index:04d}.py", f"VALUE = {index}\n")
    _write(repo / "zzz_src" / "real_module.py", "def real_symbol():\n    return 1\n")

    engine = _engine(repo)
    found = _relatives(engine._find_candidate_files(None), repo)

    assert "zzz_src/real_module.py" in found
    assert not engine.candidates_truncated
    assert len(found) == 1


def test_search_end_to_end_excludes_ignored_file(tmp_path: Path):
    """A rota AST completa (search) não devolve snippet de arquivo ignorado."""
    repo = _init_repo(tmp_path / "repo")
    _write(repo / ".gitignore", "data/\n")
    _write(repo / "data" / "leak.py", "def leaked_symbol():\n    return 'ignored'\n")
    _write(repo / "src" / "app.py", "def leaked_symbol():\n    return 'real'\n")

    engine = _engine(repo)
    response = asyncio.run(
        engine.search(Needle3Query(query="leaked_symbol", max_tokens=500))
    )

    assert response.snippets
    assert all("data/" not in snippet.file_path.replace("\\", "/") for snippet in response.snippets)
    assert any("src/app.py" in snippet.file_path for snippet in response.snippets)


def test_gitignore_is_additive_with_per_call_exclude_patterns(tmp_path: Path):
    """Padrões por chamada somam-se ao gitignore, sem removê-lo."""
    repo = _init_repo(tmp_path / "repo")
    _write(repo / ".gitignore", "generated/\n")
    _write(repo / "generated" / "noisy.py", "VALUE = 1\n")
    _write(repo / "src" / "manual.py", "VALUE = 2\n")
    _write(repo / "src" / "skip_me.py", "VALUE = 3\n")

    engine = _engine(repo)
    found = _relatives(
        engine._find_candidate_files(None, exclude_patterns=["skip_me.py"]), repo
    )
    layers = engine.applied_exclusion_layers()

    assert found == {"src/manual.py"}
    assert LAYER_EXPLICIT_PATTERNS in layers
    assert LAYER_GITIGNORE in layers


def test_exclusion_layer_names_is_pure_and_stable():
    """A lista de camadas exposta pelo motor é pura, ordenada e sem duplicatas."""
    assert exclusion_layer_names(gitignore_applied=False) == (LAYER_BUILTINS,)
    assert exclusion_layer_names(gitignore_applied=True) == (
        LAYER_BUILTINS,
        LAYER_GITIGNORE,
    )
    assert exclusion_layer_names(
        gitignore_applied=True,
        workspace_ignore_applied=True,
        explicit_patterns_applied=True,
    ) == (
        LAYER_BUILTINS,
        LAYER_WORKSPACE_IGNORE,
        LAYER_EXPLICIT_PATTERNS,
        LAYER_GITIGNORE,
    )
