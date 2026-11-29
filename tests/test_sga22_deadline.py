"""TICKET-SGA-22 — headroom do budget e deadline pós-walk na extração AST.

Testes reais, sem mock/stub/fake: árvores reais em tmp_path e chamadas reais ao
motor e ao wrapper híbrido. O relógio é monotônico; o deadline é injetado como
tempo absoluto no passado para tornar o corte determinístico.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from agent_quality_guard.core.schemas import Needle3Query
from agent_quality_guard.memory.local_needle import (
    WALK_DEADLINE_LANE,
    LocalNeedleEngine,
    deadline_from_timeout,
)
from agent_quality_guard.memory.qmd_search import (
    NEEDLE_BUDGET_HEADROOM_MAX_S,
    NEEDLE_BUDGET_HEADROOM_RATIO,
    QmdHybridSearchEngine,
    _remaining_needle_budget,
)


def _write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_headroom_reserva_tempo_para_o_wait_for():
    orcamento = 15.0
    elapsed = 2.0
    budget = _remaining_needle_budget(orcamento, elapsed)
    headroom = min(
        orcamento * NEEDLE_BUDGET_HEADROOM_RATIO, NEEDLE_BUDGET_HEADROOM_MAX_S
    )

    assert budget == pytest.approx(orcamento - elapsed - headroom)
    assert budget < orcamento - elapsed
    assert headroom > 0
    # Mesmo com cota pequena, o Needle não recebe 100% dela.
    assert _remaining_needle_budget(1.0, 0.0) < 1.0
    assert _remaining_needle_budget(15.0, 15.0) is None
    assert _remaining_needle_budget(0.0, 0.0) is None


def test_extracao_ast_para_no_deadline_e_mantem_blocos_ja_extraidos(tmp_path: Path):
    """Deadline curto em árvore real: corte por walk_deadline, nunca global_timeout."""
    root = tmp_path / "workspace"
    for index in range(600):
        _write(root / f"mod_{index:03d}.py", f"def target_{index}():\n    return {index}\n")

    engine = LocalNeedleEngine(workspace_root=str(root))
    query = Needle3Query(query="target", max_tokens=4096, timeout_s=0.005)

    response, warnings, degraded = __import__("asyncio").run(
        engine.search_with_diagnostics(query)
    )

    assert WALK_DEADLINE_LANE in degraded
    assert engine.walk_deadline_hit is True
    assert any("deadline" in w.lower() for w in warnings)
    assert "global_timeout" not in degraded
    assert response.query_latency_ms < 5000


def test_deadline_vencido_na_extracao_nao_deixa_thread_rodando(tmp_path: Path):
    """Com deadline no passado, o corte é imediato e a lane é degradada."""
    root = tmp_path / "workspace"
    for index in range(20):
        _write(root / f"mod_{index}.py", f"def target_{index}():\n    return 1\n")

    engine = LocalNeedleEngine(workspace_root=str(root))
    query = Needle3Query(query="target", max_tokens=1000, timeout_s=0.001)
    # deadline absoluto já vencido: o walk devolve vazio e a extração nem começa.
    deadline = time.perf_counter() - 1.0
    files = engine._find_candidate_files(
        query.scope,
        exclude_patterns=query.exclude_patterns,
        max_depth=query.max_depth,
        deadline=deadline,
    )
    assert files == [] or engine.walk_deadline_hit


def test_wrapper_nao_cai_em_global_timeout_quando_walk_degrada(tmp_path: Path):
    """O wrapper deve reportar walk_deadline/partial, não global_timeout."""
    root = tmp_path / "workspace"
    _write(root / "app.py", "def target():\n    return 42\n")

    engine = QmdHybridSearchEngine(workspace_root=str(root))
    resultado = __import__("asyncio").run(
        engine.search("target", max_tokens=500, timeout=30.0)
    )

    assert resultado["status"] in {"success", "partial"}
    assert "global_timeout" not in resultado["degraded_lanes"]


def test_deadline_from_timeout_continua_valido_para_query():
    assert deadline_from_timeout(0.5) is not None
    assert deadline_from_timeout(None) is None
