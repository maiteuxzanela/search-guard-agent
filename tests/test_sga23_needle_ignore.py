"""TICKET-SGA-23 itens 1 e 3 — paridade do toggle .gitignore e ignore global absoluto.

Testes reais: repositório git real em tmp_path e arquivo de ignore real.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from agent_quality_guard.memory.local_needle import (
    GLOBAL_IGNORE_ENV,
    global_ignore_path,
)
from agent_quality_guard.memory.qmd_search import QmdHybridSearchEngine

GIT = shutil.which("git")


def _write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _repo(root: Path) -> Path:
    assert GIT is not None
    root.mkdir(parents=True, exist_ok=True)
    subprocess.run([GIT, "-C", str(root), "init", "-q", "."], check=True)
    return root


def test_rg_respeita_toggle_gitignore(monkeypatch, tmp_path: Path):
    """Com CIRURGIC_USE_GITIGNORE=0, arquivo ignorado volta a ser encontrado."""
    root = _repo(tmp_path / "repo")
    _write(root / ".gitignore", "ignored_dir/\n")
    _write(root / "ignored_dir" / "alvo.py", "def alvo():\n    return 1\n")
    _write(root / "visivel.py", "def alvo():\n    return 2\n")

    monkeypatch.delenv("CIRURGIC_USE_GITIGNORE", raising=False)
    ligado = __import__("asyncio").run(
        QmdHybridSearchEngine(workspace_root=str(root)).search(
            "alvo", max_tokens=500, timeout=10.0
        )
    )
    monkeypatch.setenv("CIRURGIC_USE_GITIGNORE", "0")
    desligado = __import__("asyncio").run(
        QmdHybridSearchEngine(workspace_root=str(root)).search(
            "alvo", max_tokens=500, timeout=10.0
        )
    )

    ligados = {s["file"] for s in ligado["snippets"]}
    desligados = {s["file"] for s in desligado["snippets"]}
    assert "visivel.py" in ligados
    assert "ignored_dir/alvo.py" not in ligados
    assert "ignored_dir/alvo.py" in desligados


def test_global_ignore_so_aceita_caminho_absoluto(monkeypatch, tmp_path: Path):
    arquivo = _write(tmp_path / "ignore", "pesado/\n")
    monkeypatch.setenv(GLOBAL_IGNORE_ENV, str(arquivo))
    assert global_ignore_path() == arquivo

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(GLOBAL_IGNORE_ENV, "ignore")
    resolvido = global_ignore_path()
    assert resolvido.is_absolute()
    assert resolvido != tmp_path / "ignore"
    assert not resolvido.exists()

    monkeypatch.delenv(GLOBAL_IGNORE_ENV, raising=False)
    with monkeypatch.context() as ctx:
        ctx.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
        assert global_ignore_path() == tmp_path / "xdg" / "search-guard" / "ignore"
