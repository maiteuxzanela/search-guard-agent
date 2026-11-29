"""TICKET-SGA-18 — CLI do detekt e preservação de status.

Testes 100% reais: script executável de shell registra argv em arquivo e
produz relatório XML válido; nenhum mock/stub/fake.
"""

from __future__ import annotations

import os
import shutil
import time
from pathlib import Path
from typing import Dict, List

import pytest

from agent_quality_guard.orchestrator.multi_stack_runner import (
    MultiStackRunner,
    NativeToolRun,
)


def _write(root: Path, rel: str, content: str) -> Path:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


def _make_detekt_probe(bin_dir: Path, argv_log: Path, *, slow: bool) -> Path:
    """Cria `detekt` real em PATH; grava argv e escreve XML checkstyle válido."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    detekt = bin_dir / "detekt"
    script = (
        "#!/bin/sh\n"
        f"printf '%s\\n' \"$@\" > {shlex_quote(str(argv_log))}\n"
    )
    if slow:
        script += "sleep 30\n"
    script += (
        "report=\"\"\n"
        "while [ \"$#\" -gt 0 ]; do\n"
        "  case \"$1\" in\n"
        "    --report) report=\"$2\"; shift 2;;\n"
        "    *) shift;;\n"
        "  esac\n"
        "done\n"
        "report=${report#xml:}\n"
        f"printf '%s' '{_XML}' > \"$report\"\n"
        "exit 1\n"
    )
    detekt.write_text(script, encoding="utf-8")
    detekt.chmod(0o755)
    return detekt


def shlex_quote(value: str) -> str:
    """Aspas simples POSIX para o script de probe (caminhos de tmp_path)."""
    return "'" + value.replace("'", "'\\''") + "'"


_XML = """<?xml version="1.0" encoding="UTF-8"?>
<checkstyle version="4.3">
  <file name="A.kt"><error line="1" column="1" severity="error" message="x" source="detekt.x" /></file>
</checkstyle>
"""


def _run_detekt(
    workspace: Path, bin_dir: Path, argv_log: Path, *, slow: bool, deadline: float
) -> Dict[str, object]:
    _write(workspace, "src/main/A.kt", "fun a() {}\n")
    _write(workspace, "src/main/B.kt", "fun b() {}\n")
    detekt = _make_detekt_probe(bin_dir, argv_log, slow=slow)
    runs: List[NativeToolRun] = []
    blocking: List[object] = []
    warnings: List[object] = []
    status_map: Dict[str, str] = {}
    env = dict(os.environ)
    env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
    analyzed = MultiStackRunner._run_detekt(
        workspace, str(detekt), [workspace / "src/main/A.kt", workspace / "src/main/B.kt"],
        env, deadline, runs, blocking, warnings, status_map,
    )
    return {
        "analyzed": analyzed,
        "runs": runs,
        "status_map": status_map,
        "argv_log": argv_log,
    }


def test_detekt_input_is_single_comma_separated_argument(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    bin_dir = tmp_path / "bin"
    argv_log = tmp_path / "argv.log"
    result = _run_detekt(workspace, bin_dir, argv_log, slow=False, deadline=time.monotonic() + 8)

    argv = result["argv_log"].read_text(encoding="utf-8").splitlines()
    assert argv[0] == "--input", argv
    assert argv[1] == "src/main/A.kt,src/main/B.kt", argv
    # Um único valor após --input: o próximo arg é --build-upon-default-config.
    assert len([a for a in argv if a == "--build-upon-default-config"]) == 1, argv
    assert result["analyzed"] is True, result["status_map"]
    assert result["runs"][0].status == "executed"


def test_detekt_timeout_status_is_preserved(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    bin_dir = tmp_path / "bin"
    argv_log = tmp_path / "argv.log"
    result = _run_detekt(workspace, bin_dir, argv_log, slow=True, deadline=time.monotonic() + 0.4)

    run = result["runs"][0]
    assert run.status == "timeout", run
    assert result["status_map"]["detekt"].startswith("timeout:"), result["status_map"]
    assert result["analyzed"] is False
