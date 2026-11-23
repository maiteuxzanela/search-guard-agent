"""TICKET-SGA-13 (Fase A) — detecção de stack, UNKNOWN acionável e interpretador.

Testes 100% reais: fixtures em ``tmp_path``, pytest executado em subprocesso
real e quality gate determinístico sem mock/stub.
"""

import asyncio
import json
import os
import sys
from pathlib import Path

import pytest

from agent_quality_guard.mcp_server import _quality_guard_core
from agent_quality_guard.orchestrator.multi_stack_runner import MultiStackRunner
from agent_quality_guard.orchestrator.pytest_chunk_runner import (
    INTERPRETER_SERVER_FALLBACK,
    INTERPRETER_WORKSPACE_VENV,
    PytestChunkRunner,
)


def _write(root: Path, rel: str, content: str) -> Path:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


def _build_tampa_layout(root: Path) -> None:
    """Repositório multi-projeto fiel ao caso que ficava invisível (UNKNOWN).

    Raiz Gradle/Kotlin sem código Python de produção, cuja ÚNICA evidência
    Python é uma suíte pytest real em ``tests/``; subprojeto com manifesto
    canônico em ``receptor-linux/``.
    """
    _write(root, "build.gradle.kts", 'plugins { kotlin("jvm") version "1.9.0" }\n')
    _write(root, "settings.gradle.kts", 'rootProject.name = "receptor"\n')
    _write(root, "gradle.properties", "org.gradle.jvmargs=-Xmx2g\n")
    _write(root, "tests/test_ok.py", "def test_soma_stdlib() -> None:\n    assert 1 + 1 == 2\n")
    _write(root, "receptor-linux/pyproject.toml", '[project]\nname = "receptor-linux"\n')
    _write(root, "scripts/x.mjs", "export const versao = 1;\n")


# ── Item 1/2: capability Python por suíte real + detecção multi-projeto ────────


def test_python_suite_is_python_capability_and_detection_declares_gradle(tmp_path: Path):
    _build_tampa_layout(tmp_path)

    capabilities = MultiStackRunner.detect_capabilities(tmp_path)

    assert capabilities["stack"] == "PYTHON_GENERIC"
    assert capabilities["stack"] == MultiStackRunner.detect_stack(tmp_path)
    assert "PYTHON_GENERIC" in capabilities["detected_stacks"]
    # Gradle é capability DECLARADA, nunca stack executável nesta fase.
    assert "ANDROID_GRADLE" in capabilities["detected_stacks"]
    assert capabilities["detected_stacks"][0] == "PYTHON_GENERIC"
    assert "receptor-linux" in capabilities["detected_projects"]
    assert capabilities["probed_manifests"]
    assert capabilities["scanned_dirs"][0] == "."


def test_gradle_only_is_declared_and_never_executable_stack(tmp_path: Path):
    _write(tmp_path, "build.gradle.kts", "plugins {}\n")

    assert MultiStackRunner.detect_stack(tmp_path) == "UNKNOWN"
    capabilities = MultiStackRunner.detect_capabilities(tmp_path)
    assert capabilities["detected_stacks"] == ["ANDROID_GRADLE"]


# ── Item 4/Item 1: gate real no layout multi-projeto ──────────────────────────


def test_quality_guard_runs_real_python_layer_on_multi_project_layout(tmp_path: Path):
    _build_tampa_layout(tmp_path)

    response = asyncio.run(_quality_guard_core(workspace=str(tmp_path)))

    assert response["status"] in {"APPROVED", "REJECTED"}
    assert "PYTHON_GENERIC" in response["detected_stacks"]
    assert "ANDROID_GRADLE" in response["detected_stacks"]
    assert "receptor-linux" in response["detected_projects"]
    assert response["detection_probed_manifests"]
    assert response["detection_scanned_dirs"]
    assert response["interpreter_source"] in {"server_fallback", "workspace_venv", "project_venv"}
    # Invariante: nenhuma aprovação sem camada executada.
    assert response["layers_executed"], "nenhuma camada executada em layout multi-projeto"
    if response["passed"]:
        assert response["verdict_state"] == "VERIFIED_PASS"
        assert response["evidence_executed"] is True


# ── Item 3/Item 4: UNKNOWN acionável ──────────────────────────────────────────


def test_unknown_verdict_is_actionable_and_never_passes(tmp_path: Path):
    response = asyncio.run(_quality_guard_core(workspace=str(tmp_path)))

    assert response["passed"] is False
    assert response["status"] == "REJECTED"
    assert response["verdict_state"] in {"INCONCLUSIVE", "VERIFIED_FAIL"}
    assert response["detection_probed_manifests"], "manifestos procurados não expostos"
    assert response["detection_scanned_dirs"], "diretórios varridos não expostos"
    assert response["detected_stacks"] == []
    message = response["message"] + " " + " ".join(response["inconclusive_reasons"])
    assert "Manifestos procurados" in message
    assert "Diretórios varridos" in message
    assert "destravar" in message.lower()


# ── Item 5: resolvedor de interpretador ───────────────────────────────────────


def _make_executable_python(path: Path) -> Path:
    """Cria um interpretador REAL (delega ao sys.executable), sem mock."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8")
    path.chmod(0o755)
    return path


def test_resolve_interpreter_prefers_workspace_venv(tmp_path: Path):
    fake_python = _make_executable_python(tmp_path / ".venv" / "bin" / "python")

    prefix, label, source = PytestChunkRunner.resolve_interpreter(str(tmp_path))

    assert source == INTERPRETER_WORKSPACE_VENV
    assert prefix == [str(fake_python)]
    assert label == str(fake_python)
    assert Path(prefix[0]).is_file() and os.access(prefix[0], os.X_OK)


def test_resolve_interpreter_falls_back_to_server_python(tmp_path: Path):
    prefix, label, source = PytestChunkRunner.resolve_interpreter(str(tmp_path))

    assert source == INTERPRETER_SERVER_FALLBACK
    assert prefix == [sys.executable]
    assert label == sys.executable


def test_resolve_interpreter_uses_detected_project_venv(tmp_path: Path):
    _write(tmp_path, "receptor-linux/pyproject.toml", '[project]\nname = "receptor"\n')
    project_python = _make_executable_python(tmp_path / "receptor-linux" / ".venv" / "bin" / "python")

    prefix, _label, source = PytestChunkRunner.resolve_interpreter(str(tmp_path))

    assert source == "project_venv"
    assert prefix == [str(project_python)]


# ── Item 5: honestidade de ambiente (não é reprovação de mérito) ──────────────


def test_missing_module_under_server_fallback_is_inconclusive_not_fail(tmp_path: Path):
    _write(
        tmp_path,
        "tests/test_env.py",
        "import modulo_inexistente_sga13\n\n\ndef test_importa_modulo() -> None:\n"
        "    assert modulo_inexistente_sga13 is not None\n",
    )

    response = asyncio.run(_quality_guard_core(workspace=str(tmp_path)))

    assert response["passed"] is False
    assert response["status"] == "REJECTED"
    assert response["verdict_state"] == "INCONCLUSIVE"
    assert response["verdict_state"] != "VERIFIED_FAIL"
    assert response["interpreter_source"] == INTERPRETER_SERVER_FALLBACK
    combined = " ".join(response["inconclusive_reasons"]) + " " + response["message"]
    assert "modulo_inexistente_sga13" in combined
    assert "server_fallback" in combined


def test_import_error_with_project_interpreter_is_real_defect(tmp_path: Path):
    """Spec Item 5: com interpretador do PROJETO resolvido, ImportError é defeito real.

    O carve-out de ambiente só vale para ``server_fallback``; se o ``.venv`` do
    workspace foi resolvido, o ``ImportError`` NÃO pode virar INCONCLUSIVE.
    """
    _make_executable_python(tmp_path / ".venv" / "bin" / "python")
    _write(
        tmp_path,
        "tests/test_env_venv.py",
        "import modulo_inexistente_sga13_venv\n\n\ndef test_importa() -> None:\n"
        "    assert modulo_inexistente_sga13_venv is not None\n",
    )

    response = asyncio.run(_quality_guard_core(workspace=str(tmp_path)))

    assert response["interpreter_source"] == INTERPRETER_WORKSPACE_VENV
    assert response["passed"] is False
    assert response["verdict_state"] == "VERIFIED_FAIL"
    assert response["verdict_state"] != "INCONCLUSIVE"


def test_plain_failure_under_server_fallback_is_verified_fail(tmp_path: Path):
    """Anti-gaming: o carve-out de ambiente não pode engolir falha de mérito.

    Falha comum (assert) sob ``server_fallback`` NÃO é ambiente: é defeito real
    (VERIFIED_FAIL). Garante que o INCONCLUSIVE de ambiente seja cirúrgico.
    """
    _write(
        tmp_path,
        "tests/test_falha.py",
        "def test_asserção_falha() -> None:\n    assert 1 + 1 == 3\n",
    )

    response = asyncio.run(_quality_guard_core(workspace=str(tmp_path)))

    assert response["interpreter_source"] == INTERPRETER_SERVER_FALLBACK
    assert response["passed"] is False
    assert response["verdict_state"] == "VERIFIED_FAIL"
    assert response["verdict_state"] != "INCONCLUSIVE"


# ── Item 2/5-regressão: stack singular preservada para stacks single-existing ─


@pytest.mark.parametrize(
    ("files", "expected_stack"),
    [
        (("pyproject.toml",), "PYTHON_GENERIC"),
        (("package.json",), "NODE_JS_GENERIC"),
        (("Cargo.toml",), "RUST_CARGO"),
        (("go.mod",), "GO_MODULE"),
        (("pubspec.yaml",), "DART_FLUTTER"),
        ((), "UNKNOWN"),
    ],
)
def test_detect_stack_single_stack_regression(
    tmp_path: Path, files: tuple[str, ...], expected_stack: str,
):
    for name in files:
        _write(tmp_path, name, json.dumps({"name": "x"}) if name == "package.json" else "")

    assert MultiStackRunner.detect_stack(tmp_path) == expected_stack
    assert MultiStackRunner.detect_capabilities(tmp_path)["stack"] == expected_stack
