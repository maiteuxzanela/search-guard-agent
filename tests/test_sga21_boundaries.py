"""TICKET-SGA-21 — limites de validação e de filesystem.

Testes reais: monkeypatch apenas redireciona gettempdir; a exceção OSError
é produzida pelo filesystem real. Nenhum mock/stub/fake de dependência.
"""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

import pytest

from agent_quality_guard.mcp_server import _quality_guard_core
from agent_quality_guard.orchestrator.hermetic_env import (
    HermeticEnvError,
    build_hermetic_env,
    cleanup_hermetic_env,
)


def test_tmp_dir_mkdir_oserror_degrades_to_inconclusive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(blocker))

    response = asyncio.run(_quality_guard_core(workspace=str(tmp_path)))

    assert response["passed"] is False
    assert response["status"] == "REJECTED"
    assert response["verdict_state"] == "INCONCLUSIVE"
    assert response["evidence_executed"] is False
    assert any("diretório temporário" in r for r in response["inconclusive_reasons"])
    assert response["layers_executed"] == []


def test_hermetic_error_is_explicit_not_silent(tmp_path: Path) -> None:
    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    base = {
        "HOME": str(tmp_path / "home"),
        "JEV_HERMETIC_CACHE_DIR": str(blocker / "cache"),
    }
    with pytest.raises(HermeticEnvError) as caught:
        build_hermetic_env(tmp_path / "guard_tmp", base)
    assert "ambiente isolado" in str(caught.value)


def test_cleanup_keeps_root_when_requested(tmp_path: Path) -> None:
    base = {"HOME": str(tmp_path / "home"), "JEV_KEEP_HERMETIC": "1"}
    env = build_hermetic_env(tmp_path / "guard_tmp", base)
    root = Path(env["HOME"]).parent
    assert root.is_dir()
    cleanup_hermetic_env(env, base)
    assert root.is_dir(), "JEV_KEEP_HERMETIC=1 deve preservar a raiz"
