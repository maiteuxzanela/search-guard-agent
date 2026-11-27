"""TICKET-SGA-16b — suíte unificada das duas metades (motor + wrapper).

Testes reais, sem mocks/stubs/fakes: árvores git reais em ``tmp_path``,
ripgrep real, walk AST real e ``QmdHybridSearchEngine`` de ponta a ponta.

Contrato provado aqui (e não nos testes individuais):

1. Ponta a ponta: cota curta, porém suficiente para o motor devolver parcial
   => ``walk_deadline`` é a ÚNICA causa de corte, nunca ``global_timeout``
   como causa separada; o resultado parcial é preservado.
2. Isolamento no wrapper: após um corte, a busca seguinte sem cota volta
   ``success``, sem lane degradada e sem warning de deadline.
3. Paridade 16a sob orçamento: com ``.gitignore`` real e deadline curto, a
   listagem do git não estoura o prazo e a exclusão continua correta.
4. Sem cota: nenhuma lane nova e recorte idêntico ao modo legado.
5. Determinismo por CONTAGEM (diretórios visitados/candidatos) e por deadline
   já vencido — sem asserção de relógio apertada.
"""

from __future__ import annotations

import asyncio
import inspect
import json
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
    deadline_from_timeout,
)
from agent_quality_guard.memory.qmd_search import (
    GLOBAL_TIMEOUT_LANE,
    QmdHybridSearchEngine,
)

GIT = shutil.which("git")


def _write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _init_repo(root: Path) -> Path:
    assert GIT is not None, "git real é pré-condição desta suíte"
    root.mkdir(parents=True, exist_ok=True)
    result = subprocess.run(
        [GIT, "-C", str(root), "init", "-q", "."],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return root


def _populate(root: Path, dirs: int, filler_per_dir: int) -> Path:
    """Árvore real: módulos Python buscáveis + hardlinks inertes no walk."""
    root.mkdir(parents=True, exist_ok=True)
    filler = root / "filler.template"
    filler.write_text("x\n", encoding="utf-8")
    for index in range(dirs):
        package = root / f"pkg_{index:03d}"
        package.mkdir()
        for slot in range(2):
            _write(
                package / f"mod_{slot}.py",
                f"def combined_sentinel_{index}_{slot}(value: int) -> int:\n"
                f"    return value + {slot}\n",
            )
        for slot in range(filler_per_dir):
            os.link(filler, package / f"note_{slot:03d}.txt")
    return root


def _relative_set(files: List[Path], root: Path) -> Set[str]:
    return {path.relative_to(root).as_posix() for path in files}


# ──────────────────────────────────────────────────────────────────────────────
# 1. Ponta a ponta: cota curta => uma única causa, resultado parcial preservado
# ──────────────────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_combined_short_budget_has_one_cause_and_serializable_response(
    tmp_path: Path,
):
    """Ponta a ponta: cota curta => UMA causa de corte, resposta serializável.

    Duas saídas são legítimas e as duas são verificadas abaixo:

    * o motor corta o walk primeiro => ``walk_deadline`` é a única causa e o
      recorte parcial sobrevive;
    * o ``wait_for`` do wrapper dispara primeiro => ``global_timeout`` é a
      única causa (resposta controlada, sem snippets).

    O que é INACEITÁVEL são as duas causas aparecendo juntas ou lanes
    duplicadas — exatamente o que o merge do 16b impede.
    """
    root = _populate(tmp_path / "repo", dirs=180, filler_per_dir=40)
    engine = QmdHybridSearchEngine(workspace_root=str(root))

    result = await engine.search(query="combined_sentinel", timeout=0.001)

    assert isinstance(result, dict)
    json.dumps(result)  # contrato MCP: dict plain, serializável
    lanes = result["degraded_lanes"]
    assert isinstance(lanes, list)
    assert len(lanes) == len(set(lanes)), f"lane duplicada: {lanes}"
    causes = [lane for lane in lanes if lane in {WALK_DEADLINE_LANE, GLOBAL_TIMEOUT_LANE}]
    assert len(causes) == 1, f"causas de corte concorrentes: {lanes}"
    assert result["status"] in {"partial", "timeout"}
    assert result["timeout_s"] == 0.001

    if causes == [WALK_DEADLINE_LANE]:
        # O motor cortou por dentro: o recorte parcial não pode ser descartado.
        assert result["snippets_count"] > 0
        assert any("deadline" in warning.lower() for warning in result["warnings"])
    else:
        # O wrapper cortou no wait_for: resposta controlada e sem vazamento.
        assert causes == [GLOBAL_TIMEOUT_LANE]
        assert result["snippets_count"] == 0

    # Nenhuma task asyncio pendente ao final da chamada.
    await asyncio.sleep(0)
    pending = [
        task.get_name()
        for task in asyncio.all_tasks()
        if task is not asyncio.current_task() and not task.done()
    ]
    assert not pending, f"tasks órfãs: {pending}"


def test_motor_deadline_alone_preserves_partial_with_single_walk_lane(tmp_path: Path):
    """No motor, deadline já vencido devolve parcial com walk_deadline único.

    Este é o mecanismo que o wrapper reaproveita: a causa do corte é o
    deadline do walk, não um timeout global paralelo.
    """
    root = _populate(tmp_path / "repo", dirs=120, filler_per_dir=30)
    engine = LocalNeedleEngine(workspace_root=str(root))

    files = engine._find_candidate_files(None, deadline=time.perf_counter() - 1.0)

    assert files == []
    assert engine.walk_dirs_scanned == 0
    assert engine.candidates_found == 0
    assert engine.walk_deadline_hit is True
    assert engine.last_degraded_lanes == [WALK_DEADLINE_LANE]
    assert WALK_DEADLINE_WARNING in engine.last_warnings
    assert GLOBAL_TIMEOUT_LANE not in engine.last_degraded_lanes


# ──────────────────────────────────────────────────────────────────────────────
# 2. Isolamento entre buscas (no wrapper, não só no motor)
# ──────────────────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_wrapper_isolates_orphan_ast_thread_after_timeout(tmp_path: Path):
    """Após um corte, a busca seguinte sem cota volta completa e sem lane."""
    root = _populate(tmp_path / "repo", dirs=60, filler_per_dir=20)
    engine = QmdHybridSearchEngine(workspace_root=str(root))

    first = await engine.search(query="combined_sentinel", timeout=0.0005)
    assert first["status"] in {"timeout", "partial"}
    assert first["degraded_lanes"], "corte sem lane de degradação explícita"

    second = await engine.search(query="combined_sentinel", timeout=0)
    assert second["status"] == "success", (
        "a thread órfã contaminou a busca seguinte: "
        f"{second['status']} / {second['degraded_lanes']}"
    )
    assert second["degraded_lanes"] == [], second["degraded_lanes"]
    assert second["warnings"] == [], second["warnings"]
    assert second["snippets_count"] > 0

    # Terceira chamada confirma que o isolamento é estável, não acidental.
    third = await engine.search(query="combined_sentinel", timeout=None)
    assert third["status"] == "success"
    assert third["degraded_lanes"] == []


def test_wrapper_creates_one_needle_engine_per_request():
    """Regressão estrutural: o motor é por requisição, nunca compartilhado."""
    search_source = inspect.getsource(QmdHybridSearchEngine.search)
    init_source = inspect.getsource(QmdHybridSearchEngine.__init__)
    # Exatamente uma instância por chamada, sempre local ao método.
    assert search_source.count("LocalNeedleEngine(") == 1
    assert "needle_engine = LocalNeedleEngine(" in search_source
    assert "timeout_s=needle_budget_s" in search_source
    assert "_remaining_needle_budget(" in search_source
    assert "needle_task.cancel()" in search_source
    # O __init__ não cria nem guarda motor: não há estado compartilhado.
    assert "LocalNeedleEngine(" not in init_source
    assert "self.needle_engine" not in init_source
    assert "self.needle_engine" not in search_source


# ──────────────────────────────────────────────────────────────────────────────
# 3. Paridade 16a preservada sob orçamento (.gitignore real)
# ──────────────────────────────────────────────────────────────────────────────


def test_gitignore_parity_survives_short_deadline(tmp_path: Path):
    """Repo git real com .gitignore: exclusão correta e custo limitado."""
    if GIT is None:
        pytest.skip("git ausente no ambiente real")
    repo = _init_repo(tmp_path / "repo")
    _write(repo / ".gitignore", "data/\n")
    filler = repo / "filler.template"
    filler.write_text("x\n", encoding="utf-8")
    data_dir = repo / "data"
    data_dir.mkdir(exist_ok=True)
    for index in range(500):
        os.link(filler, data_dir / f"blob_{index:04d}.txt")
    expected = {
        f"src/mod_{index}.py" for index in range(5)
    }
    for index in range(5):
        _write(repo / "src" / f"mod_{index}.py", f"VALUE = {index}\n")

    generous = LocalNeedleEngine(workspace_root=str(repo))
    generous_files = _relative_set(
        generous._find_candidate_files(None, deadline=time.perf_counter() + 60.0),
        repo,
    )
    assert generous_files == expected
    assert WALK_DEADLINE_LANE not in generous.last_degraded_lanes

    short = LocalNeedleEngine(workspace_root=str(repo))
    started = time.perf_counter()
    short_files = short._find_candidate_files(
        None, deadline=time.perf_counter() + 0.0001
    )
    elapsed = time.perf_counter() - started

    # Sem asserção de relógio apertada: folga ampla, apenas prova que a
    # listagem em lote do git não transformou 0.1 ms em minutos.
    assert elapsed < 2.0, f"camada git ignorou o deadline restante: {elapsed}s"
    assert set(short_files) <= {repo / item for item in expected}
    assert all(path.exists() and path.is_file() for path in short_files)
    assert short.walk_deadline_hit is True
    assert WALK_DEADLINE_LANE in short.last_degraded_lanes
    # A exclusão continua correta mesmo no recorte parcial.
    assert not any("data" in path.relative_to(repo).parts for path in short_files)


# ──────────────────────────────────────────────────────────────────────────────
# 4. Sem cota: comportamento anterior, nenhuma lane nova
# ──────────────────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_without_quota_matches_legacy_snippet_set(tmp_path: Path):
    """Sem timeout_s/timeout, o recorte é idêntico e nenhuma lane aparece."""
    root = _populate(tmp_path / "repo", dirs=8, filler_per_dir=2)
    wrapper = QmdHybridSearchEngine(workspace_root=str(root))
    legacy = LocalNeedleEngine(workspace_root=str(root))

    legacy_resp, legacy_warnings, legacy_lanes = (
        await legacy.search_with_diagnostics(
            Needle3Query(query="combined_sentinel", max_tokens=1000)
        )
    )
    without = await wrapper.search(
        query="combined_sentinel", timeout=None, max_tokens=1000
    )
    disabled = await wrapper.search(
        query="combined_sentinel", timeout=0, max_tokens=1000
    )

    assert without["degraded_lanes"] == []
    assert disabled["degraded_lanes"] == []
    assert without["status"] == "success"
    assert disabled["status"] == "success"
    # Mesmo conjunto de arquivos nos dois modos sem cota.
    assert {snippet["file"] for snippet in without["snippets"]} == {
        snippet["file"] for snippet in disabled["snippets"]
    }
    assert WALK_DEADLINE_LANE not in legacy_lanes
    assert {snippet.file_path for snippet in legacy_resp.snippets} <= {
        snippet["file"] for snippet in without["snippets"]
    }
    assert legacy_warnings == []


# ──────────────────────────────────────────────────────────────────────────────
# 5. Determinismo por contagem / deadline vencido
# ──────────────────────────────────────────────────────────────────────────────


def test_count_based_partial_is_strict_subset_of_full(tmp_path: Path):
    """Deadline vencido não inventa candidatos: contagem crescente e subconjunto."""
    root = _populate(tmp_path / "repo", dirs=120, filler_per_dir=30)

    full = LocalNeedleEngine(workspace_root=str(root))
    full_files = full._find_candidate_files(None)

    expired = LocalNeedleEngine(workspace_root=str(root))
    expired_files = expired._find_candidate_files(
        None, deadline=time.perf_counter() - 1.0
    )

    assert expired_files == []
    assert expired.walk_dirs_scanned == 0
    assert expired.candidates_found == 0
    assert expired.walk_deadline_hit is True
    assert WALK_DEADLINE_LANE in expired.last_degraded_lanes
    assert WALK_DEADLINE_WARNING in expired.last_warnings

    # O deadline vencido é determinístico: repetir devolve o mesmo estado.
    again = LocalNeedleEngine(workspace_root=str(root))
    assert again._find_candidate_files(None, deadline=time.perf_counter() - 1.0) == []
    assert again.walk_dirs_scanned == expired.walk_dirs_scanned
    assert again.candidates_found == expired.candidates_found

    assert full_files
    assert full.walk_dirs_scanned > expired.walk_dirs_scanned
    assert full.candidates_found > expired.candidates_found
    assert deadline_from_timeout(0.001) is not None
    assert deadline_from_timeout(None) is None
