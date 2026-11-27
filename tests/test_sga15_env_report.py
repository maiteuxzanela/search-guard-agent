"""TICKET-SGA-15 (2ª fatia): resolução do ripgrep e relatório de ambiente efetivo.

Testes reais, sem mock: binários de fixture são arquivos executáveis em
``tmp_path``, e o caminho do guard é exercitado de ponta a ponta com workspaces
reais em ``tmp_path`` (pytest de verdade no subprocesso).
"""

from __future__ import annotations

import asyncio
import json
import os
import pathlib
from pathlib import Path

import pytest

from agent_quality_guard.mcp_server import _env_report_fields, _quality_guard_core
from agent_quality_guard.memory.qmd_search import (
    RG_BINARY_ENV_VAR,
    find_rg_binary,
)

_ENV_KEYS = ["home", "config", "data", "state", "cache", "runtime", "tmp"]


def _executable(path: Path) -> Path:
    """Cria um executável real (script POSIX) em ``path``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def _isolate_home_and_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, bin_dir: Path) -> None:
    """HOME vazio e PATH apenas com o diretório de fixture (sem `rg` do host)."""
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", str(bin_dir))


# ──────────────────────────────────────────────────────────────────────────────
# 1. Cadeia de resolução do ripgrep
# ──────────────────────────────────────────────────────────────────────────────


def test_invalid_override_is_ignored_and_chain_continues(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    """JEV_RG_BINARY inválido não interrompe: a cadeia cai no `which`."""
    bin_dir = tmp_path / "bin"
    fixture_rg = _executable(bin_dir / "rg")
    _isolate_home_and_path(monkeypatch, tmp_path, bin_dir)

    invalid = tmp_path / "nao-existe" / "rg"
    monkeypatch.setenv(RG_BINARY_ENV_VAR, str(invalid))

    resolved = find_rg_binary()
    assert resolved == str(fixture_rg)
    assert resolved != str(invalid)


def test_non_executable_override_is_ignored(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Arquivo existente mas sem bit de execução também é ignorado."""
    bin_dir = tmp_path / "bin"
    fixture_rg = _executable(bin_dir / "rg")
    _isolate_home_and_path(monkeypatch, tmp_path, bin_dir)

    not_executable = tmp_path / "rg-sem-x"
    not_executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    not_executable.chmod(0o644)
    monkeypatch.setenv(RG_BINARY_ENV_VAR, str(not_executable))

    assert find_rg_binary() == str(fixture_rg)


def test_valid_override_wins_over_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """JEV_RG_BINARY válido tem precedência sobre o `rg` do PATH."""
    bin_dir = tmp_path / "bin"
    path_rg = _executable(bin_dir / "rg")
    override_rg = _executable(tmp_path / "override" / "rg")
    _isolate_home_and_path(monkeypatch, tmp_path, bin_dir)

    monkeypatch.setenv(RG_BINARY_ENV_VAR, str(override_rg))

    resolved = find_rg_binary()
    assert resolved == str(override_rg)
    assert resolved != str(path_rg)


# ──────────────────────────────────────────────────────────────────────────────
# 2. Relatório de ambiente efetivo no payload do agent_quality_guard
# ──────────────────────────────────────────────────────────────────────────────


def _write_passing_suite(workspace: Path) -> None:
    tests_dir = workspace / "tests"
    tests_dir.mkdir(parents=True, exist_ok=True)
    (tests_dir / "test_ok.py").write_text(
        "def test_ok():\n    assert True\n", encoding="utf-8"
    )


def test_response_carries_effective_env_and_secret_names_only(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    """Execução real fornece o relatório: 7 chaves fixas e só nomes de segredo."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _write_passing_suite(workspace)

    secret_value = "valor-que-nao-pode-vazar-0123456789"
    monkeypatch.setenv("JEV_TEST_API_KEY", secret_value)

    payload = asyncio.run(_quality_guard_core(workspace=str(workspace)))

    effective_env = payload.get("effective_env")
    assert isinstance(effective_env, dict)
    assert list(effective_env) == _ENV_KEYS
    for value in effective_env.values():
        assert os.path.isabs(value), value
    assert effective_env["home"].endswith("/home")
    assert effective_env["runtime"].endswith("/runtime")
    assert effective_env["tmp"].endswith("/tmp")

    assert "JEV_TEST_API_KEY" in payload.get("host_secret_var_names", [])
    serialized = json.dumps(payload)
    assert secret_value not in serialized


def test_response_without_environment_report_stays_backward_compatible(tmp_path: Path):
    """Execução sem testes não fornece relatório: campos ficam neutros."""
    workspace = tmp_path / "vazio"
    workspace.mkdir()

    payload = asyncio.run(_quality_guard_core(workspace=str(workspace)))

    assert payload.get("effective_env") is None
    assert payload.get("host_secret_var_names") == []
    # Campos anteriores continuam presentes no mesmo formato.
    assert isinstance(payload.get("pytest_chunks"), list)
    assert "verdict_state" in payload
    assert "message" in payload


def test_effective_env_keys_are_the_fixed_contract(tmp_path: Path):
    """O normalizador aceita os nomes do produtor e emite as 7 chaves fixas."""
    producer_style = {
        "HOME": "/run/home",
        "XDG_CONFIG_HOME": "/run/config",
        "XDG_DATA_HOME": "/run/data",
        "XDG_STATE_HOME": "/run/state",
        "XDG_CACHE_HOME": "/run/cache",
        "XDG_RUNTIME_DIR": "/run/runtime",
        "TMPDIR": "/run/tmp",
        "PATH": "/bin",
    }
    fields = _env_report_fields({"effective_env": producer_style})
    assert list(fields["effective_env"]) == _ENV_KEYS
    assert fields["effective_env"]["runtime"] == "/run/runtime"

    already_canonical = {key: f"/x/{key}" for key in _ENV_KEYS}
    fields = _env_report_fields({"effective_env": already_canonical})
    assert fields["effective_env"] == already_canonical
