"""TICKET-SGA-16b — orçamento de tempo e cancelamento real na busca híbrida.

Testes reais, sem mocks: as árvores são criadas em ``tmp_path`` e o motor
híbrido roda de ponta a ponta (ripgrep real + walk AST real). O objetivo é
provar que:

* ``Needle3Query.timeout_s`` é aditivo, opcional e validado;
* o wrapper calcula o restante REAL da cota e o repassa à lane AST;
* um corte por orçamento devolve resposta serializável, em prazo controlado,
  com UMA causa de degradação e sem task asyncio pendente;
* sem ``timeout_s`` o resultado do motor é idêntico ao anterior.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import time
from pathlib import Path

import pytest
from pydantic import ValidationError

from agent_quality_guard.core.schemas import Needle3Query
from agent_quality_guard.memory.local_needle import LocalNeedleEngine
from agent_quality_guard.memory.qmd_search import (
    GLOBAL_TIMEOUT_LANE,
    WALK_DEADLINE_LANE,
    QmdHybridSearchEngine,
    _merge_degraded_lanes,
    _remaining_needle_budget,
)


def _write_tree(root: Path, module_count: int) -> Path:
    """Cria árvore real de código Python (sem mock) com símbolos buscáveis."""
    root.mkdir(parents=True, exist_ok=True)
    for index in range(module_count):
        package = root / f"pkg_{index // 20:02d}"
        package.mkdir(exist_ok=True)
        functions = "\n".join(
            f"def budget_sentinel_{index}_{slot}(value: int) -> int:\n"
            f"    return value + {slot}\n"
            for slot in range(3)
        )
        (package / f"module_{index:03d}.py").write_text(
            functions, encoding="utf-8"
        )
    return root


# ──────────────────────────────────────────────────────────────────────────────
# Contrato do schema
# ──────────────────────────────────────────────────────────────────────────────


def test_needle3query_timeout_s_is_optional_and_additive():
    """Payload antigo continua válido e o campo novo é opcional."""
    legacy = Needle3Query(query="budget_sentinel")
    assert legacy.timeout_s is None

    explicit = Needle3Query(query="budget_sentinel", timeout_s=1.25)
    assert explicit.timeout_s == 1.25
    # O dump sem o campo novo é idêntico ao payload legado.
    assert explicit.model_dump(exclude={"timeout_s"}) == legacy.model_dump(
        exclude={"timeout_s"}
    )
    assert legacy.model_dump()["timeout_s"] is None


@pytest.mark.parametrize("invalid", [0, 0.0, -0.001, -5.0])
def test_needle3query_rejects_non_positive_timeout_s(invalid: float):
    """Contrato 16b: ``<= 0`` é rejeitado explicitamente na validação."""
    with pytest.raises(ValidationError):
        Needle3Query(query="budget_sentinel", timeout_s=invalid)


def test_remaining_budget_omits_exhausted_or_disabled_quota():
    """O wrapper só envia orçamento positivo; cota desativada/esgotada => None."""
    # SGA-22 (Maya): 12% de headroom com teto de 2s — 15 - 1.8 - 2 = 11.2.
    # O valor antigo 13.0 ignorava a reserva e causava global_timeout.
    assert _remaining_needle_budget(15.0, 2.0) == pytest.approx(11.2)
    assert _remaining_needle_budget(15.0, 15.0) is None
    assert _remaining_needle_budget(15.0, 20.0) is None
    assert _remaining_needle_budget(0.0, 0.0) is None
    assert _remaining_needle_budget(-1.0, 0.0) is None


# ──────────────────────────────────────────────────────────────────────────────
# Merge de lanes: sem duplicata e com uma única causa de corte
# ──────────────────────────────────────────────────────────────────────────────


def test_merge_degraded_lanes_deduplicates_and_keeps_single_cause():
    """Lane repetida não duplica; walk_deadline absorve global_timeout."""
    assert _merge_degraded_lanes(
        ["ripgrep_lexical", "ripgrep_lexical"], ["needle_ast", "needle_ast"]
    ) == ["ripgrep_lexical", "needle_ast"]

    assert _merge_degraded_lanes([], [WALK_DEADLINE_LANE, WALK_DEADLINE_LANE]) == [
        WALK_DEADLINE_LANE
    ]
    assert _merge_degraded_lanes(
        [GLOBAL_TIMEOUT_LANE], [WALK_DEADLINE_LANE]
    ) == [WALK_DEADLINE_LANE]
    assert _merge_degraded_lanes(
        [WALK_DEADLINE_LANE], [GLOBAL_TIMEOUT_LANE]
    ) == [WALK_DEADLINE_LANE]


# ──────────────────────────────────────────────────────────────────────────────
# Paridade: sem timeout_s o motor AST não muda de comportamento
# ──────────────────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_engine_without_timeout_s_is_identical(tmp_path: Path):
    """Query legada e query com orçamento folgado produzem o mesmo recorte."""
    root = _write_tree(tmp_path / "repo", module_count=8)
    engine = LocalNeedleEngine(workspace_root=str(root))

    legacy_resp, legacy_warnings, legacy_lanes = (
        await engine.search_with_diagnostics(
            Needle3Query(query="budget_sentinel", max_tokens=1000)
        )
    )
    budget_resp, budget_warnings, budget_lanes = (
        await engine.search_with_diagnostics(
            Needle3Query(query="budget_sentinel", max_tokens=1000, timeout_s=30.0)
        )
    )

    legacy_snippets = [
        (s.file_path, s.start_line, s.end_line, s.content)
        for s in legacy_resp.snippets
    ]
    budget_snippets = [
        (s.file_path, s.start_line, s.end_line, s.content)
        for s in budget_resp.snippets
    ]
    assert budget_snippets == legacy_snippets
    assert budget_warnings == legacy_warnings
    assert budget_lanes == legacy_lanes
    assert WALK_DEADLINE_LANE not in legacy_lanes


# ──────────────────────────────────────────────────────────────────────────────
# Cota global curta: resposta controlada, serializável e sem task pendente
# ──────────────────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_small_budget_returns_controlled_single_cause_response(
    tmp_path: Path,
):
    """Árvore grande + cota de 1 ms: degradação única, sem lane duplicada."""
    root = _write_tree(tmp_path / "repo", module_count=120)
    engine = QmdHybridSearchEngine(workspace_root=str(root))

    started = time.monotonic()
    res = await engine.search(query="budget_sentinel", timeout=0.001)
    wall_seconds = time.monotonic() - started

    # Prazo controlado: a cota é de 1 ms; a margem cobre spawn do ripgrep,
    # agendamento de threads e a re-checagem de deadline, não o walk inteiro.
    assert wall_seconds < 5.0, f"busca estourou o prazo controlado: {wall_seconds}s"

    # Resposta serializável (contrato MCP: dict plain).
    payload = json.dumps(res)
    assert "budget_sentinel" in payload or res["snippets_count"] == 0

    lanes = res["degraded_lanes"]
    assert lanes == list(dict.fromkeys(lanes)), f"lane duplicada: {lanes}"
    deadline_causes = [
        lane for lane in lanes if lane in {WALK_DEADLINE_LANE, GLOBAL_TIMEOUT_LANE}
    ]
    assert len(deadline_causes) == 1, f"causas de corte concorrentes: {lanes}"
    assert res["status"] in {"partial", "timeout"}

    # Nenhuma task asyncio pendente ao fim da chamada (as tasks de lane foram
    # canceladas; a thread do walk é responsabilidade do orçamento do motor).
    deadline = time.monotonic() + 5.0
    pending = []
    while True:
        pending = [
            task
            for task in asyncio.all_tasks()
            if task is not asyncio.current_task() and not task.done()
        ]
        if not pending or time.monotonic() >= deadline:
            break
        await asyncio.sleep(0.01)
    assert not pending, [
        task.get_name() for task in pending
    ]


def test_wrapper_wires_remaining_budget_into_needle_query():
    """Regressão estrutural: o wrapper calcula e envia o orçamento à lane AST."""
    source = inspect.getsource(QmdHybridSearchEngine.search)
    assert "_remaining_needle_budget(" in source
    assert "timeout_s=needle_budget_s" in source
    assert "asyncio.wait_for(" in source
    assert "needle_task.cancel()" in source


@pytest.mark.asyncio
async def test_search_after_timeout_is_isolated_from_orphan_ast_thread(
    tmp_path: Path,
):
    """A thread AST órfã de um timeout não contamina a busca seguinte.

    Regressão real: com um único ``LocalNeedleEngine`` compartilhado, a thread
    cancelada pelo ``wait_for`` ainda escrevia ``walk_deadline`` no estado da
    instância e a requisição seguinte (sem orçamento) voltava ``partial``.
    """
    root = _write_tree(tmp_path / "repo", module_count=30)
    engine = QmdHybridSearchEngine(workspace_root=str(root))

    first = await engine.search(query="budget_sentinel", timeout=0.0005)
    assert first["status"] in {"timeout", "partial"}
    assert first["degraded_lanes"], "corte sem lane de degradação explícita"

    second = await engine.search(query="budget_sentinel", timeout=0)
    assert second["status"] == "success"
    assert WALK_DEADLINE_LANE not in second["degraded_lanes"]
    assert second["warnings"] == []
