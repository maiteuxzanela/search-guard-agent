"""TICKET-SGA-19 — âncoras de toolchain do hospedeiro no ambiente hermético.

Testes reais com diretórios criados em tmp_path; HOME/XDG_* isolados continuam
apontando para a raiz hermetic-*. Nenhum mock.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_quality_guard.orchestrator.hermetic_env import (
    HermeticEnvError,
    build_hermetic_env,
    cleanup_hermetic_env,
)


def _base_env(host: Path) -> dict[str, str]:
    return {
        "HOME": str(host / "home"),
        "XDG_CONFIG_HOME": str(host / "config"),
        "XDG_DATA_HOME": str(host / "data"),
        "XDG_STATE_HOME": str(host / "state"),
        "XDG_RUNTIME_DIR": str(host / "runtime"),
        "XDG_CACHE_HOME": str(host / "cache"),
        "TMPDIR": str(host / "tmp"),
        "PATH": "/usr/bin:/bin",
    }


def _make_anchor(host: Path, name: str, relative: str) -> str:
    path = host / "home" / relative
    path.mkdir(parents=True, exist_ok=True)
    return str(path)


def test_host_toolchain_anchors_are_preserved_isolated_paths_are_not(tmp_path: Path) -> None:
    host = tmp_path / "host"
    expected = {
        "CARGO_HOME": _make_anchor(host, "CARGO_HOME", ".cargo"),
        "RUSTUP_HOME": _make_anchor(host, "RUSTUP_HOME", ".rustup"),
        "GOPATH": _make_anchor(host, "GOPATH", "go"),
        "GOMODCACHE": _make_anchor(host, "GOMODCACHE", "go/pkg/mod"),
        "PUB_CACHE": _make_anchor(host, "PUB_CACHE", ".pub-cache"),
        "GRADLE_USER_HOME": _make_anchor(host, "GRADLE_USER_HOME", ".gradle"),
    }
    poetry = host / "cache" / "pypoetry" / "virtualenvs"
    poetry.mkdir(parents=True)
    expected["POETRY_VIRTUALENVS_PATH"] = str(poetry)
    base = _base_env(host)
    tmp_dir = tmp_path / "guard_tmp"

    env = build_hermetic_env(tmp_dir, base)
    try:
        for variable, path in expected.items():
            assert env[variable] == path, (variable, env.get(variable), path)
        root = Path(env["HOME"]).parent
        assert root.parent == tmp_dir.resolve() or root.parent == tmp_dir
        assert root.name.startswith("hermetic-")
        for variable in ("HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME",
                         "XDG_RUNTIME_DIR", "TMPDIR"):
            assert env[variable].startswith(str(root)), (variable, env[variable])
    finally:
        cleanup_hermetic_env(env, base)


def test_missing_host_toolchain_dir_is_not_invented(tmp_path: Path) -> None:
    host = tmp_path / "host"
    base = _base_env(host)
    env = build_hermetic_env(tmp_path / "guard_tmp", base)
    try:
        for variable in ("CARGO_HOME", "RUSTUP_HOME", "GOPATH", "GOMODCACHE",
                         "PUB_CACHE", "GRADLE_USER_HOME", "POETRY_VIRTUALENVS_PATH"):
            assert variable not in env, (variable, env.get(variable))
    finally:
        cleanup_hermetic_env(env, base)


def test_explicit_anchor_wins_over_default(tmp_path: Path) -> None:
    host = tmp_path / "host"
    explicit = host / "custom-cargo"
    explicit.mkdir(parents=True)
    base = _base_env(host)
    base["CARGO_HOME"] = str(explicit)
    env = build_hermetic_env(tmp_path / "guard_tmp", base)
    try:
        assert env["CARGO_HOME"] == str(explicit)
    finally:
        cleanup_hermetic_env(env, base)


def test_root_is_removed_when_cache_creation_fails(tmp_path: Path) -> None:
    host = tmp_path / "host"
    base = _base_env(host)
    tmp_dir = tmp_path / "guard_tmp"
    # JEV_HERMETIC_CACHE_DIR aponta para um ARQUIVO: mkdir falha com OSError
    # depois que a raiz hermetic-* já foi criada.
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x", encoding="utf-8")
    base["JEV_HERMETIC_CACHE_DIR"] = str(blocker / "cache")

    with pytest.raises(HermeticEnvError):
        build_hermetic_env(tmp_dir, base)

    leftovers = [p for p in tmp_dir.iterdir() if p.name.startswith("hermetic-")]
    assert leftovers == [], leftovers
