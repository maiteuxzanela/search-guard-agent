"""Matriz determinística do TICKET-SGA-12 (saneamento das 4 ressalvas do Portão 2).

Cobertura por item:

1. ``PytestChunkRunner._execute_single_chunk`` usa o recorte unificado de
   ``MultiStackRunner._failure_details_for`` (nome do teste real + asserção +
   anexo bruto), sem depender do cabeçalho ``FAILURES`` do pytest.
2. A escada pura ``_non_js_static_verdict`` fecha o fail-open real das stacks
   não-JS (Rust/Go/Dart), com precedência crítico > bloqueio > inconclusivo.
3. ``static_diagnostic=True`` no fluxo Python acumula as violações da Camada 1
   (NeedleASTGuard) e segue para Screener/bridge/Tree-Sitter sem nunca aprovar,
   incluindo os achados do AST Guard no payload final.
4. Docs/schema alinhados ao Laudo de Inviabilidade (``passed=False``,
   ``approved_with_caveat=False``).

Sem mocks: os testes materializam workspaces reais em ``tmp_path`` e exercitam
pytest/bridge/Tree-Sitter de verdade via subprocesso/import real.
"""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

from agent_quality_guard.core import schemas
from agent_quality_guard.core.schemas import VerdictState
from agent_quality_guard.mcp_server import (
    LAYER_AST_GUARD,
    LAYER_NATIVE,
    LAYER_TESTS,
    LAYER_TREE_SITTER,
    _non_js_static_verdict,
    _quality_guard_core,
)
from agent_quality_guard.orchestrator.pytest_chunk_runner import PytestChunkRunner


def _write(root: Path, rel: str, content: str) -> Path:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


# ──────────────────────────────────────────────────────────────────────────────
# Item 1 — failure_details unificado no PytestChunkRunner
# ──────────────────────────────────────────────────────────────────────────────


def test_pytest_chunk_failure_details_attribute_real_test(tmp_path: Path):
    """O chunk atribui a falha ao teste real, sem depender de ``FAILURES``."""
    _write(
        tmp_path,
        "tests/test_calc.py",
        "def test_soma_intencionalmente_vermelha() -> None:\n"
        "    assert 2 + 2 == 5\n",
    )

    chunk = ("chunk_sga12", ["tests/test_calc.py"])
    result = PytestChunkRunner._execute_single_chunk(
        chunk, str(tmp_path), sys.executable, 120,
    )

    assert result["passed"] is False
    details = result["failure_details"]
    assert details, "failure_details não pode ficar vazio numa falha real"
    assert details[0].startswith("Testes com falha:")
    assert "test_soma_intencionalmente_vermelha" in details[0]
    assert any("Trecho bruto da saída" in item for item in details)


# ──────────────────────────────────────────────────────────────────────────────
# Item 2 — escada pura de veredito não-JS (fail-open removido)
# ──────────────────────────────────────────────────────────────────────────────


def test_non_js_verdict_critical_tool_is_inconclusive():
    passed, verdict, status, kind = _non_js_static_verdict(
        None, ["cargo"], 0, [],
    )

    assert passed is False
    assert verdict == VerdictState.INCONCLUSIVE.value
    assert status == "REJECTED"
    assert kind == "critical_tool"


def test_non_js_verdict_blocking_is_verified_fail():
    passed, verdict, status, kind = _non_js_static_verdict(
        None, [], 2, [],
    )

    assert passed is False
    assert verdict == VerdictState.VERIFIED_FAIL.value
    assert status == "REJECTED"
    assert kind == "blocking"


def test_non_js_verdict_inconclusive_reason_never_approves():
    passed, verdict, status, kind = _non_js_static_verdict(
        None, [],
        0,
        ["bridge nativa indisponível (fail-open removido)"],
    )

    assert passed is False
    assert verdict == VerdictState.INCONCLUSIVE.value
    assert status == "REJECTED"
    assert kind == "inconclusive"


def test_non_js_verdict_empty_is_approvable():
    passed, verdict, status, kind = _non_js_static_verdict(None, [], 0, [])

    assert passed is True
    assert verdict == VerdictState.VERIFIED_PASS.value
    assert status == "APPROVED"
    assert kind == "approved"


def test_non_js_verdict_static_test_failure_inherits_non_approval():
    """Modo diagnóstico: a Camada 0 vermelha nunca vira aprovação."""
    passed, verdict, status, kind = _non_js_static_verdict(
        {"verdict_state": VerdictState.VERIFIED_FAIL.value, "summary": "suíte vermelha"},
        [],
        0,
        [],
    )

    assert passed is False
    assert verdict == VerdictState.VERIFIED_FAIL.value
    assert status == "REJECTED"
    assert kind == "static_diagnostic"


# ──────────────────────────────────────────────────────────────────────────────
# Item 3 — static_diagnostic=True integral no fluxo Python
# ──────────────────────────────────────────────────────────────────────────────


def test_static_diagnostic_accumulates_ast_guard_and_runs_all_layers(tmp_path: Path):
    # (a) teste real falhando
    _write(tmp_path, "src/calc.py", "def add(a: int, b: int) -> int:\n    return a + b\n")
    _write(
        tmp_path,
        "tests/test_calc.py",
        "from src.calc import add\n\n\n"
        "def test_add() -> None:\n"
        "    assert add(2, 2) == 5\n",
    )
    # (b) eval perigoso em arquivo de produção (Camada 1 — AST Guard)
    _write(tmp_path, "src/danger.py", "def run(value: str):\n    return eval(value)\n")
    # (c) exceção engolida em outro arquivo (Camada 4 — Tree-Sitter)
    _write(
        tmp_path,
        "src/leaky.py",
        "def swallow() -> None:\n"
        "    try:\n"
        "        pass\n"
        "    except Exception:\n"
        "        pass\n",
    )

    # A bridge nativa resolve ruff/mypy pelo PATH; o interpretador da suíte vive
    # em .venv/bin e é o diretório real das ferramentas desta stack.
    venv_bin = str(Path(sys.executable).parent)
    previous_path = os.environ.get("PATH", "")
    os.environ["PATH"] = venv_bin + os.pathsep + previous_path
    try:
        response = asyncio.run(
            _quality_guard_core(
                workspace=str(tmp_path), audit_mode="full", static_diagnostic=True,
            )
        )
    finally:
        os.environ["PATH"] = previous_path

    assert response["passed"] is False
    assert response["status"] == "REJECTED"
    # Bloqueio determinístico comprovado (AST Guard + meta-regra) vence
    # inconclusivo no modo diagnóstico — e nunca aprova.
    assert response["verdict_state"] == VerdictState.VERIFIED_FAIL.value

    # Achado do AST Guard (Camada 1) presente no payload final.
    blocking = response["blocking_ast_violations"]
    assert any(
        str(v["rule_id"]).lower() in {"dangerous_eval_exec", "dangerous_eval"}
        and str(v["file_path"]).endswith("src/danger.py")
        for v in blocking
    ), f"achado do AST Guard ausente: {blocking}"

    # Camada 4 cobriu o arquivo da exceção engolida.
    assert response["layer2_meta_rule_violations"], "Camada 4 sem achados anexados"

    # As 4 camadas do pipeline Python executaram (nenhuma mascarada).
    executed = set(response["layers_executed"])
    assert {LAYER_TESTS, LAYER_AST_GUARD, LAYER_NATIVE, LAYER_TREE_SITTER} <= executed
    assert not (
        {LAYER_TESTS, LAYER_AST_GUARD, LAYER_NATIVE, LAYER_TREE_SITTER}
        & set(response["layers_skipped"])
    ), "layers_skipped mascara camada executada"


# ──────────────────────────────────────────────────────────────────────────────
# Item 4 — docs/schema alinhados ao Laudo de Inviabilidade (passed=False)
# ──────────────────────────────────────────────────────────────────────────────


def test_evidence_executed_description_has_no_emergency_exception():
    description = schemas.AgentQualityGuardResponse.model_fields["evidence_executed"].description
    assert "exceto EMERGENCY_RELEASE" not in description
    assert "NUNCA aprova" in description
    assert "passed=False" in description
