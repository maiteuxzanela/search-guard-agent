"""TICKET-SGA-16b — deadline interno do walk de candidatos (rota AST).

Testes reais, sem mocks/stubs/fakes: árvores reais em ``tmp_path`` (com
hardlinks para encher diretórios sem custo de criação) e repositórios git
reais para a integração com a camada ``.gitignore`` do TICKET-SGA-16a.
"""

from __future__ import annotations

import math
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import List, Set

import pytest

from agent_quality_guard.core.schemas import Needle3Query
from agent_quality_guard.memory.local_needle import (
    WALK_DEADLINE_LANE,
    WALK_DEADLINE_WARNING,
    LocalNeedleEngine,
    _bounded_timeout,
    deadline_from_timeout,
)

GIT = shutil.which("git")


def _write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _relative_set(files: List[Path], root: Path) -> Set[str]:
    return {path.relative_to(root).as_posix() for path in files}


def _ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def _init_repo(root: Path) -> Path:
    assert GIT is not None
    root.mkdir(parents=True, exist_ok=True)
    result = subprocess.run(
        [GIT, "-C", str(root), "init", "-q", "."],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return root


def _populate_large_tree(root: Path, dirs: int, filler_per_dir: int) -> None:
    """Árvore com 2 módulos Python por diretório e muitos arquivos inertes.

    Os ``.txt`` são hardlinks de um único arquivo real: entram de verdade na
    enumeração do filesystem (encarecem o walk) sem 40 mil escritas.
    """
    root.mkdir(parents=True, exist_ok=True)
    filler = root / "filler.template"
    filler.write_text("x\n", encoding="utf-8")
    for index in range(dirs):
        package = root / f"pkg_{index:03d}"
        package.mkdir()
        for slot in range(2):
            _write(package / f"mod_{slot}.py", f"VALUE = {index}\n")
        for slot in range(filler_per_dir):
            os.link(filler, package / f"note_{slot:03d}.txt")


def test_deadline_already_expired_returns_immediately(tmp_path: Path):
    """Deadline vencido: zero diretórios enumerados e lane degradada."""
    root = tmp_path / "tree"
    for index in range(120):
        _write(root / f"pkg_{index:03d}" / "mod.py", "VALUE = 1\n")

    engine = LocalNeedleEngine(workspace_root=str(root))
    started = time.perf_counter()
    files = engine._find_candidate_files(None, deadline=time.perf_counter() - 1.0)
    elapsed = time.perf_counter() - started

    assert files == []
    assert engine.walk_dirs_scanned == 0
    assert engine.candidates_found == 0
    assert engine.walk_deadline_hit is True
    assert WALK_DEADLINE_LANE in engine.last_degraded_lanes
    assert WALK_DEADLINE_WARNING in engine.last_warnings
    # Retorno imediato: nenhum os.walk/os.scandir da árvore real aconteceu.
    assert elapsed < 0.2


def test_generous_deadline_matches_legacy_candidate_set(tmp_path: Path):
    """Com deadline folgado, o conjunto é idêntico ao legado e sem lane."""
    root = tmp_path / "tree"
    for index in range(30):
        _write(root / f"pkg_{index:03d}" / "mod_a.py", "VALUE = 1\n")
        _write(root / f"pkg_{index:03d}" / "mod_b.py", "VALUE = 2\n")
        _write(root / "docs" / f"note_{index:02d}.md", "# nota\n")

    legacy_engine = LocalNeedleEngine(workspace_root=str(root))
    legacy = _relative_set(legacy_engine._find_candidate_files(None), root)

    deadline_engine = LocalNeedleEngine(workspace_root=str(root))
    with_deadline = _relative_set(
        deadline_engine._find_candidate_files(
            None, deadline=time.perf_counter() + 60.0
        ),
        root,
    )

    assert legacy
    assert with_deadline == legacy
    assert deadline_engine.walk_deadline_hit is False
    assert WALK_DEADLINE_LANE not in deadline_engine.last_degraded_lanes
    assert WALK_DEADLINE_WARNING not in deadline_engine.last_warnings


def test_short_deadline_returns_partial_subset(tmp_path: Path):
    """Orçamento curto: lista parcial, sempre subconjunto da lista completa."""
    root = tmp_path / "big"
    _populate_large_tree(root, dirs=400, filler_per_dir=100)

    # Aquecimento do cache de diretórios antes de medir o walk completo.
    warmup = LocalNeedleEngine(workspace_root=str(root))
    warmup._find_candidate_files(None)

    full_engine = LocalNeedleEngine(workspace_root=str(root))
    started = time.perf_counter()
    full_files = full_engine._find_candidate_files(None)
    full_seconds = time.perf_counter() - started
    assert full_files

    partial_engine = LocalNeedleEngine(workspace_root=str(root))
    partial_files = partial_engine._find_candidate_files(
        None, deadline=time.perf_counter() + full_seconds * 0.5
    )

    full_set = set(full_files)
    partial_set = set(partial_files)
    assert partial_set <= full_set
    assert 0 < len(partial_files) < len(full_files)
    assert all(path.exists() and path.is_file() for path in partial_files)
    assert partial_engine.walk_deadline_hit is True
    assert partial_engine.walk_dirs_scanned > 0
    assert WALK_DEADLINE_LANE in partial_engine.last_degraded_lanes
    assert WALK_DEADLINE_WARNING in partial_engine.last_warnings
    # O walk parou de verdade: não varreu até o fim da árvore.
    assert partial_engine.walk_dirs_scanned < full_engine.walk_dirs_scanned


def test_partial_result_keeps_exclusion_layers(tmp_path: Path):
    """Deadline reduz cobertura, nunca inventa exclusão nem fura builtins."""
    root = tmp_path / "tree"
    for index in range(60):
        _write(root / f"pkg_{index:03d}" / "mod.py", "VALUE = 1\n")
    _write(root / "node_modules" / "dep.py", "VALUE = 2\n")
    _write(root / "legacy" / "old.py", "VALUE = 3\n")

    engine = LocalNeedleEngine(workspace_root=str(root))
    files = engine._find_candidate_files(
        None,
        exclude_patterns=["legacy"],
        deadline=time.perf_counter() + 0.05,
    )

    for path in files:
        parts = set(path.relative_to(root).parts)
        assert "node_modules" not in parts
        assert "legacy" not in parts
        assert path.exists()


def test_gitignore_layer_fits_inside_walk_deadline(tmp_path: Path):
    """Com .gitignore real, a listagem do git não estoura o deadline do walk."""
    if GIT is None:
        pytest.skip("git ausente no ambiente real")
    repo = _init_repo(tmp_path / "repo")
    _write(repo / ".gitignore", "data/\n")
    filler = repo / "filler.template"
    filler.write_text("x\n", encoding="utf-8")
    for index in range(600):
        os.link(filler, _ensure_dir(repo / "data") / f"blob_{index:04d}.txt")
    for index in range(5):
        _write(repo / "src" / f"mod_{index}.py", f"VALUE = {index}\n")

    generous_engine = LocalNeedleEngine(workspace_root=str(repo))
    generous = _relative_set(
        generous_engine._find_candidate_files(
            None, deadline=time.perf_counter() + 60.0
        ),
        repo,
    )
    assert generous == {f"src/mod_{index}.py" for index in range(5)}
    assert WALK_DEADLINE_LANE not in generous_engine.last_degraded_lanes

    short_engine = LocalNeedleEngine(workspace_root=str(repo))
    started = time.perf_counter()
    # Orçamento menor que o spawn do git: o probe/listagem é cortado e o walk
    # não pode estourar o prazo por causa da camada .gitignore.
    short_files = short_engine._find_candidate_files(
        None, deadline=time.perf_counter() + 0.0001
    )
    elapsed = time.perf_counter() - started

    # A camada em lote é limitada ao tempo restante: nada de minutos.
    assert elapsed < 0.2
    assert set(short_files) <= {
        repo / "src" / f"mod_{index}.py" for index in range(5)
    }
    assert all(path.exists() for path in short_files)
    assert short_engine.walk_deadline_hit is True
    assert WALK_DEADLINE_LANE in short_engine.last_degraded_lanes


def test_deadline_helpers_reject_invalid_budgets():
    """Só número finito > 0 vira deadline; o resto mantém o modo legado."""
    now = time.perf_counter()
    positive = deadline_from_timeout(2.0)
    assert positive is not None and positive > now

    for invalid in (None, 0, 0.0, -1.0, math.nan, math.inf, "2", True, False):
        assert deadline_from_timeout(invalid) is None

    expired = time.perf_counter() - 0.5
    assert _bounded_timeout(15.0, expired) is None
    assert _bounded_timeout(15.0, None) == 15.0
    remaining = _bounded_timeout(15.0, time.perf_counter() + 0.05)
    assert remaining is not None and 0 < remaining <= 0.06


def test_query_without_timeout_s_keeps_legacy_walk(tmp_path: Path):
    """A query atual não tem ``timeout_s``; getattr devolve None (modo legado)."""
    root = tmp_path / "tree"
    _write(root / "mod.py", "VALUE = 1\n")

    query = Needle3Query(query="VALUE", max_tokens=200)
    assert deadline_from_timeout(getattr(query, "timeout_s", None)) is None

    engine = LocalNeedleEngine(workspace_root=str(root))
    files = engine._find_candidate_files(
        query.scope,
        exclude_patterns=query.exclude_patterns,
        max_depth=query.max_depth,
        deadline=deadline_from_timeout(getattr(query, "timeout_s", None)),
    )
    assert _relative_set(files, root) == {"mod.py"}
    assert engine.walk_deadline_hit is False
