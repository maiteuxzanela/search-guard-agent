"""TICKET-SGA-16c — Camada de ignore global do usuário (léxica e AST).

Testes reais, sem mocks: arquivos de configuração reais em ``tmp_path``,
``LocalNeedleEngine`` real e rota léxica real (ripgrep quando presente, grep
do sistema como fallback), com ``HOME``/``XDG_CONFIG_HOME`` isolados por teste
para que a configuração do hospedeiro nunca vaze para a suíte.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import List

import pytest

from agent_quality_guard.memory.local_needle import (
    GLOBAL_IGNORE_DISABLE_ENV,
    GLOBAL_IGNORE_ENV,
    LAYER_BUILTINS,
    LAYER_EXPLICIT_PATTERNS,
    LAYER_GITIGNORE,
    LAYER_GLOBAL_IGNORE,
    LAYER_WORKSPACE_IGNORE,
    MAX_CANDIDATE_FILES,
    LocalNeedleEngine,
    exclusion_layer_names,
    global_ignore_path,
    load_global_ignore,
    merge_exclude_patterns,
)
from agent_quality_guard.memory.qmd_search import QmdHybridSearchEngine
from agent_quality_guard.orchestrator.hermetic_env import (
    build_hermetic_env,
    cleanup_hermetic_env,
)

MARKER = "GLOBAL_LAYER_MARKER"


@pytest.fixture(autouse=True)
def _isolated_user_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Nenhum caminho de config do hospedeiro participa dos testes."""
    home = tmp_path / "host_home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv(GLOBAL_IGNORE_ENV, raising=False)
    monkeypatch.delenv(GLOBAL_IGNORE_DISABLE_ENV, raising=False)


def _write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _source(path: Path, value: int = 1) -> Path:
    return _write(path, f"{MARKER} = {value}\n")


def _relatives(files: List[Path], root: Path) -> set:
    return {path.relative_to(root).as_posix() for path in files}


def _engine(root: Path) -> LocalNeedleEngine:
    return LocalNeedleEngine(workspace_root=str(root))


def _lexical_hits(root: Path, exclude_patterns: List[str]) -> set:
    engine = QmdHybridSearchEngine(workspace_root=str(root))
    results = engine._run_ripgrep(
        MARKER, exclude_patterns=exclude_patterns, timeout=10.0
    )
    return set(results)


def test_global_layer_excludes_heavy_dir_on_both_routes(tmp_path: Path, monkeypatch):
    """Aditivo com .cirurgicignore e explicit: as duas rotas cortam o mesmo dir."""
    root = tmp_path / "ws"
    _write(root / ".cirurgicignore", "vendored/\n")
    global_file = _write(tmp_path / "cfg" / "global-ignore", "heavy/\n")
    monkeypatch.setenv(GLOBAL_IGNORE_ENV, str(global_file))
    _source(root / "heavy" / "noisy.py", 1)
    _source(root / "vendored" / "old.py", 2)
    _source(root / "skip_me.py", 3)
    _source(root / "src" / "manual.py", 4)

    engine = _engine(root)
    found = _relatives(
        engine._find_candidate_files(None, exclude_patterns=["skip_me.py"]), root
    )
    assert found == {"src/manual.py"}
    assert engine.applied_exclusion_layers() == (
        LAYER_BUILTINS,
        LAYER_WORKSPACE_IGNORE,
        LAYER_GLOBAL_IGNORE,
        LAYER_EXPLICIT_PATTERNS,
    )
    assert LAYER_GITIGNORE not in engine.applied_exclusion_layers()

    assert _lexical_hits(root, ["skip_me.py"]) == {"src/manual.py"}


def test_merge_order_places_global_after_workspace_and_dedupes(
    tmp_path: Path, monkeypatch
):
    root = tmp_path / "ws"
    _write(root / ".cirurgicignore", "screenshots\nlegacy/\n")
    global_file = _write(
        tmp_path / "global-ignore", "legacy/\nscreenshots\nscratch\n"
    )
    monkeypatch.setenv(GLOBAL_IGNORE_ENV, str(global_file))

    merged = merge_exclude_patterns(["scratch", "legacy/"], root)
    assert merged == ["scratch", "legacy/", "screenshots"]


def test_exclusion_layer_names_is_pure_and_ordered():
    assert exclusion_layer_names(gitignore_applied=False) == (LAYER_BUILTINS,)
    assert exclusion_layer_names(
        gitignore_applied=False,
        workspace_ignore_applied=True,
        global_ignore_applied=True,
        explicit_patterns_applied=True,
    ) == (
        LAYER_BUILTINS,
        LAYER_WORKSPACE_IGNORE,
        LAYER_GLOBAL_IGNORE,
        LAYER_EXPLICIT_PATTERNS,
    )
    assert exclusion_layer_names(
        gitignore_applied=True,
        workspace_ignore_applied=True,
        global_ignore_applied=True,
        explicit_patterns_applied=True,
    )[-1] == LAYER_GITIGNORE


def test_explicit_path_wins_over_default(tmp_path: Path, monkeypatch):
    home = Path.home()
    _write(home / ".config" / "search-guard" / "ignore", "home_only/\n")
    override = _write(tmp_path / "custom" / "ignore", "override_only/\n")
    monkeypatch.setenv(GLOBAL_IGNORE_ENV, str(override))

    root = tmp_path / "ws"
    _source(root / "home_only" / "a.py")
    _source(root / "override_only" / "b.py")
    _source(root / "src" / "manual.py")

    assert global_ignore_path() == override
    found = _relatives(_engine(root)._find_candidate_files(None), root)
    assert found == {"home_only/a.py", "src/manual.py"}


def test_missing_explicit_path_never_breaks_nor_over_excludes(
    tmp_path: Path, monkeypatch
):
    monkeypatch.setenv(GLOBAL_IGNORE_ENV, str(tmp_path / "missing" / "ignore"))
    root = tmp_path / "ws"
    _source(root / "heavy" / "a.py")
    _source(root / "src" / "manual.py")

    assert load_global_ignore() == []
    engine = _engine(root)
    found = _relatives(engine._find_candidate_files(None), root)
    assert found == {"heavy/a.py", "src/manual.py"}
    assert engine.applied_exclusion_layers() == (LAYER_BUILTINS,)


def test_xdg_config_home_is_respected(tmp_path: Path, monkeypatch):
    xdg = tmp_path / "xdg"
    _write(xdg / "search-guard" / "ignore", "xdg_only/\n")
    home = Path.home()
    _write(home / ".config" / "search-guard" / "ignore", "home_only/\n")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))

    root = tmp_path / "ws"
    _source(root / "xdg_only" / "a.py")
    _source(root / "home_only" / "b.py")
    _source(root / "src" / "manual.py")

    assert global_ignore_path() == xdg / "search-guard" / "ignore"
    found = _relatives(_engine(root)._find_candidate_files(None), root)
    assert found == {"home_only/b.py", "src/manual.py"}


def test_default_follows_current_home_and_is_on_by_default(tmp_path: Path):
    home = Path.home()
    ignore_file = _write(
        home / ".config" / "search-guard" / "ignore", "home_default/\n"
    )
    assert ignore_file.is_relative_to(home)
    assert global_ignore_path() == ignore_file

    root = tmp_path / "ws"
    _source(root / "home_default" / "a.py")
    _source(root / "src" / "manual.py")

    engine = _engine(root)
    found = _relatives(engine._find_candidate_files(None), root)
    assert found == {"src/manual.py"}
    assert LAYER_GLOBAL_IGNORE in engine.applied_exclusion_layers()


def test_hermetic_home_without_file_is_absent_layer(tmp_path: Path):
    """Under a hermetic HOME the default is simply not found: no leak."""
    assert global_ignore_path() == (
        Path(os.environ["HOME"]) / ".config" / "search-guard" / "ignore"
    )
    assert not global_ignore_path().exists()

    root = tmp_path / "ws"
    _source(root / "heavy" / "a.py")
    _source(root / "src" / "manual.py")

    engine = _engine(root)
    found = _relatives(engine._find_candidate_files(None), root)
    assert found == {"heavy/a.py", "src/manual.py"}
    assert engine.applied_exclusion_layers() == (LAYER_BUILTINS,)


def test_hermetic_env_does_not_leak_host_default(tmp_path: Path, monkeypatch):
    host_home = Path.home()
    _write(host_home / ".config" / "search-guard" / "ignore", "host_secret/\n")
    base = {
        "PATH": os.environ.get("PATH", ""),
        "JEV_HERMETIC_CACHE_DIR": str(tmp_path / "cache"),
    }
    env = build_hermetic_env(tmp_path / "herm", base_env=base)
    try:
        monkeypatch.setenv("HOME", env["HOME"])
        monkeypatch.setenv("XDG_CONFIG_HOME", env["XDG_CONFIG_HOME"])
        resolved = global_ignore_path()
        assert resolved == Path(env["XDG_CONFIG_HOME"]) / "search-guard" / "ignore"
        assert load_global_ignore() == []
    finally:
        cleanup_hermetic_env(env, base_env=base)


def test_hermetic_env_only_explicit_override_crosses(
    tmp_path: Path, monkeypatch
):
    override = _write(tmp_path / "shared" / "ignore", "shared_heavy/\n")
    base = {
        "PATH": os.environ.get("PATH", ""),
        "JEV_HERMETIC_CACHE_DIR": str(tmp_path / "cache"),
        GLOBAL_IGNORE_ENV: str(override),
    }
    env = build_hermetic_env(tmp_path / "herm", base_env=base)
    try:
        monkeypatch.setenv("HOME", env["HOME"])
        monkeypatch.setenv("XDG_CONFIG_HOME", env["XDG_CONFIG_HOME"])
        monkeypatch.setenv(GLOBAL_IGNORE_ENV, env[GLOBAL_IGNORE_ENV])
        assert global_ignore_path() == override
        assert load_global_ignore() == ["shared_heavy/"]
    finally:
        cleanup_hermetic_env(env, base_env=base)


@pytest.mark.parametrize("toggle", ["0", "false", "OFF", "no"])
def test_disable_toggle_turns_layer_off(
    tmp_path: Path, monkeypatch, toggle: str
):
    ignore_file = _write(tmp_path / "global-ignore", "heavy/\n")
    monkeypatch.setenv(GLOBAL_IGNORE_ENV, str(ignore_file))
    monkeypatch.setenv(GLOBAL_IGNORE_DISABLE_ENV, toggle)

    root = tmp_path / "ws"
    _source(root / "heavy" / "a.py")
    _source(root / "src" / "manual.py")

    assert load_global_ignore() == []
    engine = _engine(root)
    found = _relatives(engine._find_candidate_files(None), root)
    assert found == {"heavy/a.py", "src/manual.py"}
    assert LAYER_GLOBAL_IGNORE not in engine.applied_exclusion_layers()


@pytest.mark.parametrize(
    "content", ["", "# only a comment\n\n   \n", "!keep\n!also/keep\n"]
)
def test_empty_comment_or_negation_only_is_empty_layer(
    tmp_path: Path, monkeypatch, content: str
):
    ignore_file = _write(tmp_path / "global-ignore", content)
    monkeypatch.setenv(GLOBAL_IGNORE_ENV, str(ignore_file))

    root = tmp_path / "ws"
    _source(root / "keep" / "a.py")
    _source(root / "src" / "manual.py")

    assert load_global_ignore() == []
    engine = _engine(root)
    found = _relatives(engine._find_candidate_files(None), root)
    assert found == {"keep/a.py", "src/manual.py"}
    assert engine.applied_exclusion_layers() == (LAYER_BUILTINS,)


def test_real_volume_global_ignore_holds_the_search_ceiling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Volume real: a camada global evita o teto de candidatos e fecha a cota.

    Prova de ponta a ponta com 900 arquivos TypeScript numa árvore real: com a
    camada ativa só o arquivo de ``src/`` entra e a busca híbrida real fecha
    dentro da cota padrão de 15 s; sem a camada, o walk enche o teto de 800
    candidatos e a mesma cota curta não fecha. Builtins (``node_modules``)
    continuam excluídos mesmo com o ignore global desligado.
    """
    root = tmp_path / "ws"
    heavy = root / "heavy"
    heavy.mkdir(parents=True)
    payload = "export function payload(value: number): number { return value * 2; }\n"
    ts_body = f"export const {MARKER} = 1;\n" + payload * 200
    for index in range(900):
        _write(heavy / f"module_{index:04d}.ts", ts_body)
    _write(root / ".cirurgicignore", "vendored/\n")
    _source(root / "src" / "manual.py")
    _source(root / "node_modules" / "pkg" / "noisy.ts")
    global_file = _write(tmp_path / "cfg" / "global-ignore", "heavy/\n")
    monkeypatch.setenv(GLOBAL_IGNORE_ENV, str(global_file))

    engine = _engine(root)
    found = _relatives(engine._find_candidate_files(None), root)
    assert found == {"src/manual.py"}
    assert engine.applied_exclusion_layers() == (
        LAYER_BUILTINS,
        LAYER_WORKSPACE_IGNORE,
        LAYER_GLOBAL_IGNORE,
    )

    started = time.perf_counter()
    result = asyncio.run(
        QmdHybridSearchEngine(workspace_root=str(root)).search(MARKER, timeout=15.0)
    )
    elapsed = time.perf_counter() - started
    assert result["status"] == "success", result
    assert {item["file"] for item in result["snippets"]} == {"src/manual.py"}
    assert elapsed < 15.0
    assert result["latency_ms"] < 15000.0

    # Sem a camada: teto de candidatos atingido, builtins ainda fora, cota curta
    # não fecha. Com a camada: a mesma cota curta fecha com o único arquivo real.
    monkeypatch.delenv(GLOBAL_IGNORE_ENV, raising=False)
    control_files = _engine(root)._find_candidate_files(None)
    control_relatives = _relatives(control_files, root)
    assert len(control_files) == MAX_CANDIDATE_FILES
    assert "src/manual.py" not in control_relatives
    assert not {path for path in control_relatives if path.startswith("node_modules/")}

    control = asyncio.run(
        QmdHybridSearchEngine(workspace_root=str(root)).search(MARKER, timeout=1.0)
    )
    assert control["status"] != "success", control

    monkeypatch.setenv(GLOBAL_IGNORE_ENV, str(global_file))
    fast = asyncio.run(
        QmdHybridSearchEngine(workspace_root=str(root)).search(MARKER, timeout=1.0)
    )
    assert fast["status"] == "success", fast
    assert {item["file"] for item in fast["snippets"]} == {"src/manual.py"}


def _run_global_ignore_probe(env: dict, repo_root: Path) -> dict:
    """Executa a resolução real num subprocesso filho e devolve o que ele viu."""
    script = (
        "import json\n"
        "from agent_quality_guard.memory.local_needle import (\n"
        "    global_ignore_path, load_global_ignore,\n"
        ")\n"
        "print(json.dumps({\n"
        "    'path': str(global_ignore_path()),\n"
        "    'patterns': load_global_ignore(),\n"
        "}))\n"
    )
    probe = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(repo_root),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert probe.returncode == 0, probe.stderr
    payload = json.loads(probe.stdout)
    assert isinstance(payload, dict)
    return payload


def test_hermetic_child_process_cannot_read_host_default(
    tmp_path: Path,
) -> None:
    """Filho real sob HOME hermético: default do host não é lido; override sim."""
    host_home = tmp_path / "fake_host_home"
    _write(host_home / ".config" / "search-guard" / "ignore", "host_secret/\n")
    repo_root = Path(__file__).resolve().parents[1]
    base = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(host_home),
        "JEV_HERMETIC_CACHE_DIR": str(tmp_path / "cache"),
    }

    env = build_hermetic_env(tmp_path / "herm", base_env=base)
    try:
        payload = _run_global_ignore_probe(env, repo_root)
        assert payload["patterns"] == []
        path = Path(payload["path"])
        assert path.parent.parent == Path(env["XDG_CONFIG_HOME"])
        assert not path.is_relative_to(host_home)
        assert not (Path(env["HOME"]) / ".config" / "search-guard" / "ignore").exists()
    finally:
        cleanup_hermetic_env(env, base)

    shared = _write(tmp_path / "shared" / "ignore", "shared_heavy/\n")
    base_override = dict(base)
    base_override[GLOBAL_IGNORE_ENV] = str(shared)
    env_override = build_hermetic_env(tmp_path / "herm_override", base_env=base_override)
    try:
        payload = _run_global_ignore_probe(env_override, repo_root)
        assert payload["patterns"] == ["shared_heavy/"]
        assert payload["path"] == str(shared)
    finally:
        cleanup_hermetic_env(env_override, base_override)
