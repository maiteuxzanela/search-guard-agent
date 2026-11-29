"""TICKET-SGA-20 — detection_fields em todos os retornos multi-stack.

Testes ponta-a-ponta reais com manifestos em tmp_path; nenhum mock.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from agent_quality_guard.mcp_server import _quality_guard_core

_DETECTION_KEYS = (
    "detected_stacks",
    "detected_projects",
    "detection_probed_manifests",
    "detection_scanned_dirs",
)


def _write(root: Path, rel: str, content: str) -> Path:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


def _assert_detection(response: dict, expected_stack: str) -> None:
    for key in _DETECTION_KEYS:
        assert response[key], (key, response.get(key))
    assert expected_stack in response["detected_stacks"], response["detected_stacks"]


def _subproject(root: Path, rel: str) -> None:
    """Garante `detected_projects` não vazio com manifesto canônico real."""
    _write(root, f"{rel}/package.json", '{"name":"sub"}\n')


def test_node_ts_bun_fail_fast_carries_detection(tmp_path: Path) -> None:
    _write(tmp_path, "package.json", '{"name":"app","scripts":{"test":"node -e \\"process.exit(0)\\""}}\n')
    _write(tmp_path, "bun.lockb", "")
    _subproject(tmp_path, "packages/sub")
    response = asyncio.run(_quality_guard_core(workspace=str(tmp_path)))
    _assert_detection(response, "NODE_TS_BUN")


def test_node_ts_bun_approved_path_carries_detection(tmp_path: Path) -> None:
    _write(tmp_path, "package.json", '{"name":"app"}\n')
    _write(tmp_path, "tests/app.test.mjs", "import test from 'node:test';\ntest('ok', () => {});\n")
    _subproject(tmp_path, "packages/sub")
    response = asyncio.run(_quality_guard_core(workspace=str(tmp_path)))
    _assert_detection(response, "NODE_TS_BUN")


def test_react_native_fail_fast_carries_detection(tmp_path: Path) -> None:
    _write(tmp_path, "package.json", '{"name":"rn","dependencies":{"react-native":"0.74.0"}}\n')
    _subproject(tmp_path, "apps/mobile")
    response = asyncio.run(_quality_guard_core(workspace=str(tmp_path)))
    _assert_detection(response, "REACT_NATIVE_EXPO")


def test_rust_fail_fast_carries_detection(tmp_path: Path) -> None:
    _write(tmp_path, "Cargo.toml", '[package]\nname = "demo"\nversion = "0.1.0"\n')
    _subproject(tmp_path, "crates/sub")
    response = asyncio.run(_quality_guard_core(workspace=str(tmp_path)))
    _assert_detection(response, "RUST_CARGO")


def test_go_fail_fast_carries_detection(tmp_path: Path) -> None:
    _write(tmp_path, "go.mod", "module example.com/demo\n\ngo 1.21\n")
    _subproject(tmp_path, "cmd/sub")
    response = asyncio.run(_quality_guard_core(workspace=str(tmp_path)))
    _assert_detection(response, "GO_MODULE")


def test_dart_fail_fast_carries_detection(tmp_path: Path) -> None:
    _write(tmp_path, "pubspec.yaml", "name: demo\nenvironment:\n  sdk: '>=3.0.0 <4.0.0'\n")
    _subproject(tmp_path, "packages/sub")
    response = asyncio.run(_quality_guard_core(workspace=str(tmp_path)))
    _assert_detection(response, "DART_FLUTTER")
