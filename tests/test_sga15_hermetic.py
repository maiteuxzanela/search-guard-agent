"""TICKET-SGA-15 (fatia SDET): isolamento hermético de ambiente por execução.

Regressão do card: o guard herdava ``HOME``/``XDG_*`` do hospedeiro. Quando o
``XDG_STATE_HOME`` do hospedeiro aponta para um diretório não gravável, a suíte
auditada falhava ao gravar o próprio estado e o guard reprovava um repositório
limpo. A proteção é o ambiente hermético criado em
``agent_quality_guard/orchestrator/hermetic_env.py`` e montado nos três pontos de
execução (``run_tests``, ``run_native_bridge``, ``_execute_single_chunk``).

Sem mock, stub ou fake: workspaces reais em ``tmp_path``, pytest/node reais em
subprocesso e executáveis de fixture (scripts POSIX reais) quando o ponto de
montagem executa uma ferramenta externa. Todo caminho de cache aponta para
``tmp_path`` — o cache real do guard nunca é tocado.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Dict, Mapping

import pytest

from agent_quality_guard.orchestrator.hermetic_env import (
    CACHE_DIR_ENV,
    KEEP_HERMETIC_ENV,
    build_hermetic_env,
    cleanup_hermetic_env,
    effective_env_paths,
    hermetic_environment,
)
from agent_quality_guard.orchestrator.multi_stack_runner import MultiStackRunner
from agent_quality_guard.orchestrator.pytest_chunk_runner import PytestChunkRunner

#: Variáveis de caminho do contrato: devem apontar para a raiz da execução.
_ROOT_PATH_KEYS = (
    "HOME",
    "XDG_CONFIG_HOME",
    "XDG_STATE_HOME",
    "XDG_DATA_HOME",
    "XDG_RUNTIME_DIR",
    "TMPDIR",
)

#: Prefixos do hospedeiro que NUNCA podem chegar ao filho.
_FORBIDDEN_PREFIXES = ("DREAMS_", "OPENCODE_", "OPENBOT_")

_HOST_SENTINELS: Dict[str, str] = {
    "HOME": "/host/home-nao-pode-vazar",
    "XDG_CONFIG_HOME": "/host/config-nao-pode-vazar",
    "XDG_STATE_HOME": "/host/state-nao-pode-vazar",
    "XDG_DATA_HOME": "/host/data-nao-pode-vazar",
    "XDG_RUNTIME_DIR": "/host/runtime-nao-pode-vazar",
    "DREAMS_HOST_STATE": "sentinel-dreams",
    "OPENCODE_HOST_STATE": "sentinel-opencode",
    "OPENBOT_HOST_STATE": "sentinel-openbot",
    "PWD": "/host/pwd-nao-pode-vazar",
    "OLDPWD": "/host/oldpwd-nao-pode-vazar",
    "JEV_CUSTOM_ALLOWLIST": "guard-value",
    "CIRURGIC_CUSTOM_ALLOWLIST": "cirurgic-value",
    "LANG": "C.UTF-8",
    "CI": "1",
}


def _apply_host_sentinels(monkeypatch: pytest.MonkeyPatch) -> None:
    """Injeta sentinelas de hospedeiro no processo pai (fonte do ambiente)."""
    for name, value in _HOST_SENTINELS.items():
        monkeypatch.setenv(name, value)


def _point_cache_to_tmp(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Fixa o cache persistente em ``tmp_path`` — nunca o cache real do guard."""
    cache = tmp_path / "hermetic-cache-fixture"
    monkeypatch.setenv(CACHE_DIR_ENV, str(cache))
    return cache


def _read_child_env(dump_path: Path) -> Dict[str, str]:
    """Lê o ambiente observado pelo subprocesso filho."""
    raw = json.loads(dump_path.read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    return {str(key): str(value) for key, value in raw.items()}


def _assert_hermetic_child(
    child: Mapping[str, str],
    host: Mapping[str, str],
    cache_dir: Path,
) -> Path:
    """Prova que o filho recebeu o ambiente do contrato, não o do hospedeiro.

    Devolve a raiz hermética inferida de ``HOME``.
    """
    root = Path(child["HOME"]).parent
    assert root.name.startswith("hermetic-"), child["HOME"]

    for key in _ROOT_PATH_KEYS:
        assert key in child, key
        value = Path(child[key])
        assert value.is_absolute(), (key, child[key])
        assert value.parent == root, (key, child[key], str(root))
        assert str(value) != host.get(key, ""), (key, child[key])

    # TMPDIR é um subdiretório real, nunca o próprio diretório da execução.
    assert child["TMPDIR"] == str(root / "tmp")
    assert child["TMPDIR"] != str(root)

    # Cache é o único diretório compartilhado/persistente do contrato.
    assert child["XDG_CACHE_HOME"] == str(cache_dir)

    # Caminhos do hospedeiro e variáveis do app não podem passar. `PWD` pode ser
    # recriado pelo próprio shell do filho, mas nunca com o valor do hospedeiro.
    assert child.get("PWD") != host.get("PWD"), child.get("PWD")
    assert child.get("OLDPWD") != host.get("OLDPWD")
    for name in child:
        assert not name.startswith(_FORBIDDEN_PREFIXES), name

    # O que a stack precisa é preservado.
    if "LANG" in host:
        assert child.get("LANG") == host["LANG"]
    for name, value in host.items():
        if name in ("JEV_CUSTOM_ALLOWLIST", "CIRURGIC_CUSTOM_ALLOWLIST"):
            assert child.get(name) == value, name
    assert host["PATH"] in child.get("PATH", ""), child.get("PATH")
    assert child.get("CI") in {host.get("CI"), "1"}
    return root


def _write_python_env_probe(workspace: Path, dump_path: Path) -> None:
    """Teste pytest real que serializa o ambiente do subprocesso filho."""
    tests_dir = workspace / "tests"
    tests_dir.mkdir(parents=True, exist_ok=True)
    (tests_dir / "test_env_probe.py").write_text(
        "import json\n"
        "import os\n"
        "from pathlib import Path\n"
        "\n"
        "\n"
        "def test_env_probe():\n"
        f"    Path({str(dump_path)!r}).write_text(\n"
        "        json.dumps(dict(os.environ)), encoding='utf-8'\n"
        "    )\n",
        encoding="utf-8",
    )


def _write_python_state_probe(workspace: Path, host_home: Path) -> None:
    """Teste pytest real que grava em ``$XDG_STATE_HOME`` e acusa vazamento."""
    tests_dir = workspace / "tests"
    tests_dir.mkdir(parents=True, exist_ok=True)
    (tests_dir / "test_writes_state.py").write_text(
        "import os\n"
        "from pathlib import Path\n"
        "\n"
        "\n"
        "def test_writes_private_state():\n"
        "    state = Path(os.environ['XDG_STATE_HOME'])\n"
        "    assert state.is_dir()\n"
        "    marker = state / 'probe.txt'\n"
        "    marker.write_text('ok', encoding='utf-8')\n"
        "    assert marker.read_text(encoding='utf-8') == 'ok'\n"
        f"    assert os.environ['HOME'] != {str(host_home)!r}\n"
        "    assert Path(os.environ['HOME']).is_dir()\n",
        encoding="utf-8",
    )


def _write_node_env_probe(workspace: Path, dump_path: Path) -> None:
    """Suíte Node real que serializa o ambiente do subprocesso filho."""
    (workspace / "package.json").write_text(
        '{"name": "probe", "type": "module"}', encoding="utf-8"
    )
    tests_dir = workspace / "tests"
    tests_dir.mkdir(parents=True, exist_ok=True)
    (tests_dir / "run_all.mjs").write_text(
        "import { writeFileSync } from 'node:fs';\n"
        f"writeFileSync({str(dump_path)!r}, JSON.stringify(process.env));\n"
        "console.log('SUÍTES: 1/1 passaram');\n",
        encoding="utf-8",
    )


def _write_ruff_env_probe(workspace: Path, dump_path: Path) -> None:
    """`ruff` de fixture (script POSIX real) que serializa o ambiente do filho."""
    bin_dir = workspace / ".venv" / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    ruff = bin_dir / "ruff"
    ruff.write_text(
        "#!/bin/sh\n"
        f"{shlex.quote(sys.executable)} -c "
        "'import json,os,sys;open(sys.argv[1],\"w\").write(json.dumps(dict(os.environ)))' "
        f"{shlex.quote(str(dump_path))}\n"
        "echo '[]'\n",
        encoding="utf-8",
    )
    ruff.chmod(0o755)
    (workspace / "app.py").write_text("x = 1\n", encoding="utf-8")


# ──────────────────────────────────────────────────────────────────────────────
# a) Caso do card: XDG_STATE_HOME do hospedeiro é somente-leitura (0555)
# ──────────────────────────────────────────────────────────────────────────────


def test_card_case_writes_state_even_with_readonly_host_xdg_state_home(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """run_tests aprova a suíte que grava estado, com XDG_STATE_HOME hostil 0555."""
    host_state = tmp_path / "host_state_readonly"
    host_state.mkdir()
    host_state.chmod(0o555)
    host_home = tmp_path / "host_home"
    host_home.mkdir()

    _apply_host_sentinels(monkeypatch)
    monkeypatch.setenv("XDG_STATE_HOME", str(host_state))
    monkeypatch.setenv("HOME", str(host_home))
    cache_dir = _point_cache_to_tmp(monkeypatch, tmp_path)

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _write_python_state_probe(workspace, host_home)
    tmp_dir = tmp_path / "guard_tmp"

    result = MultiStackRunner.run_tests(workspace, "PYTHON_GENERIC", tmp_dir)

    assert result["passed"] is True, result["failure_details"]
    assert result["total_passed"] == 1
    assert result["total_failed"] == 0
    assert result["failure_details"] == []

    effective = result["effective_env"]
    assert isinstance(effective, dict)
    root = Path(effective["HOME"]).parent
    assert root.name.startswith("hermetic-")
    assert Path(effective["XDG_STATE_HOME"]).parent == root
    assert effective["XDG_STATE_HOME"] != str(host_state)
    assert effective["XDG_CACHE_HOME"] == str(cache_dir)

    # O estado do hospedeiro permanece intacto e sem escrita da suíte.
    assert stat.S_IMODE(host_state.stat().st_mode) == 0o555
    assert list(host_state.iterdir()) == []


def test_run_tests_node_stack_receives_isolated_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Prova ponta a ponta com node real: o filho vê o ambiente do contrato."""
    _apply_host_sentinels(monkeypatch)
    cache_dir = _point_cache_to_tmp(monkeypatch, tmp_path)
    host = dict(os.environ)

    workspace = tmp_path / "node_workspace"
    workspace.mkdir()
    dump_path = tmp_path / "child_env.json"
    _write_node_env_probe(workspace, dump_path)
    tmp_dir = tmp_path / "guard_tmp"

    result = MultiStackRunner.run_tests(workspace, "NODE_TS_BUN", tmp_dir)

    assert result["passed"] is True, result["failure_details"]
    child = _read_child_env(dump_path)
    _assert_hermetic_child(child, host, cache_dir)

    effective = result["effective_env"]
    assert isinstance(effective, dict)
    for key, value in effective.items():
        assert child[key] == value, key
    # TMPDIR do filho está sob o diretório da execução do chamador.
    assert Path(effective["TMPDIR"]).parent.parent == tmp_dir


# ──────────────────────────────────────────────────────────────────────────────
# b) Os três pontos de montagem aplicam o ambiente hermético
# ──────────────────────────────────────────────────────────────────────────────


def test_run_tests_python_mount_point_applies_isolation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """run_tests: pytest real confirma contrato e coerência com effective_env."""
    _apply_host_sentinels(monkeypatch)
    cache_dir = _point_cache_to_tmp(monkeypatch, tmp_path)
    host = dict(os.environ)

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    dump_path = tmp_path / "child_env.json"
    _write_python_env_probe(workspace, dump_path)
    tmp_dir = tmp_path / "guard_tmp"

    result = MultiStackRunner.run_tests(workspace, "PYTHON_GENERIC", tmp_dir)

    assert result["passed"] is True, result["failure_details"]
    child = _read_child_env(dump_path)
    _assert_hermetic_child(child, host, cache_dir)
    effective = result["effective_env"]
    assert isinstance(effective, dict)
    for key, value in effective.items():
        assert child[key] == value, key
    assert Path(effective["TMPDIR"]).parent.parent == tmp_dir


def test_native_bridge_mount_point_applies_isolation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """run_native_bridge: o linter real recebe o ambiente hermético, não o hostil."""
    _apply_host_sentinels(monkeypatch)
    cache_dir = _point_cache_to_tmp(monkeypatch, tmp_path)
    host = dict(os.environ)

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    dump_path = tmp_path / "child_env.json"
    _write_ruff_env_probe(workspace, dump_path)

    result = MultiStackRunner.run_native_bridge(
        workspace, "PYTHON_GENERIC", source_files=[workspace / "app.py"]
    )

    assert result["critical_failures"] == [], result
    assert "ruff" in result["executed_tools"], result["skipped_tools"]
    child = _read_child_env(dump_path)
    _assert_hermetic_child(child, host, cache_dir)
    effective = result["effective_env"]
    assert isinstance(effective, dict)
    for key in _ROOT_PATH_KEYS:
        assert child[key] == effective[key], key
    assert isinstance(result["host_secret_var_names"], list)


def test_pytest_chunk_mount_point_applies_isolation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """_execute_single_chunk: chunk pytest real roda no ambiente hermético."""
    _apply_host_sentinels(monkeypatch)
    cache_dir = _point_cache_to_tmp(monkeypatch, tmp_path)
    host = dict(os.environ)

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    dump_path = tmp_path / "child_env.json"
    _write_python_env_probe(workspace, dump_path)

    result = PytestChunkRunner._execute_single_chunk(
        ("chunk_env", ["tests/test_env_probe.py"]),
        str(workspace),
        sys.executable,
        120,
    )

    assert result["passed"] is True, result["failure_details"]
    assert result["total_passed"] == 1
    child = _read_child_env(dump_path)
    _assert_hermetic_child(child, host, cache_dir)
    effective = result["effective_env"]
    assert isinstance(effective, dict)
    for key, value in effective.items():
        assert child[key] == value, key


# ──────────────────────────────────────────────────────────────────────────────
# c) API pública: diretórios 0700, raiz fora do HOME do hospedeiro
# ──────────────────────────────────────────────────────────────────────────────


def test_build_hermetic_env_creates_private_dirs_outside_host_home(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A raiz é própria, fora do HOME do hospedeiro, e todos os dirs são 0700."""
    host_home = tmp_path / "host_home"
    host_home.mkdir()
    base_env = {
        "HOME": str(host_home),
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "JEV_CUSTOM_ALLOWLIST": "guard-value",
        "XDG_STATE_HOME": "/host/state",
        "DREAMS_HOST_STATE": "sentinel",
        CACHE_DIR_ENV: str(tmp_path / "cache"),
    }

    env = build_hermetic_env(tmp_path / "base", base_env)

    root = Path(env["HOME"]).parent
    assert root.name.startswith("hermetic-")
    assert root != host_home
    assert root.parent == tmp_path / "base"
    for key in _ROOT_PATH_KEYS:
        directory = Path(env[key])
        assert directory.is_dir(), key
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700, key
        assert directory.parent == root, key

    cache = Path(env["XDG_CACHE_HOME"])
    assert cache == tmp_path / "cache"
    assert stat.S_IMODE(cache.stat().st_mode) == 0o700
    assert env["JEV_CUSTOM_ALLOWLIST"] == "guard-value"
    assert "DREAMS_HOST_STATE" not in env
    assert "XDG_STATE_HOME" in env and env["XDG_STATE_HOME"] != "/host/state"

    # Caminhos efetivos do contrato batem com o que o ambiente expõe.
    assert effective_env_paths(env) == {
        key: env[key]
        for key in (*_ROOT_PATH_KEYS, "XDG_CACHE_HOME")
        if key in env
    }
    assert set(effective_env_paths(env)) == {
        "HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR", "TMPDIR", "XDG_CACHE_HOME",
    }

    cleanup_hermetic_env(env, base_env)
    assert not root.exists()
    assert cache.is_dir()


# ──────────────────────────────────────────────────────────────────────────────
# d) Limpeza: raiz some, JEV_KEEP_HERMETIC=1 preserva, cache nunca é removido
# ──────────────────────────────────────────────────────────────────────────────


def test_cleanup_removes_root_but_never_persistent_cache(tmp_path: Path) -> None:
    """Sem KEEP a raiz desaparece; o cache persistente sobrevive."""
    cache = tmp_path / "cache"
    base_env = {"PATH": "/usr/bin", CACHE_DIR_ENV: str(cache)}

    with hermetic_environment(tmp_path / "base", base_env) as env:
        root = Path(env["HOME"]).parent
        assert root.is_dir()
        assert cache.is_dir()

    assert not root.exists()
    assert cache.is_dir()


def test_keep_hermetic_preserves_root(tmp_path: Path) -> None:
    """JEV_KEEP_HERMETIC=1 preserva a raiz para investigação, sem tocar o cache."""
    cache = tmp_path / "cache"
    base_env = {"PATH": "/usr/bin", CACHE_DIR_ENV: str(cache), KEEP_HERMETIC_ENV: "1"}

    env = build_hermetic_env(tmp_path / "base", base_env)
    root = Path(env["HOME"]).parent
    cleanup_hermetic_env(env, base_env)

    assert root.is_dir()
    assert cache.is_dir()
    # Limpeza manual do artefato de teste (não faz parte do contrato).
    shutil.rmtree(root)


def test_run_tests_honors_keep_hermetic(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """run_tests respeita JEV_KEEP_HERMETIC=1 no caminho de limpeza real."""
    monkeypatch.setenv(KEEP_HERMETIC_ENV, "1")
    _point_cache_to_tmp(monkeypatch, tmp_path)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "tests").mkdir()
    (workspace / "tests" / "test_ok.py").write_text(
        "def test_ok():\n    assert True\n", encoding="utf-8"
    )

    result = MultiStackRunner.run_tests(workspace, "PYTHON_GENERIC", tmp_path / "guard_tmp")

    assert result["passed"] is True, result["failure_details"]
    effective = result["effective_env"]
    assert isinstance(effective, dict)
    root = Path(effective["HOME"]).parent
    assert root.name.startswith("hermetic-")
    assert root.is_dir()
    shutil.rmtree(root)


# ──────────────────────────────────────────────────────────────────────────────
# e) Não-regressão: sem isolamento o mesmo cenário falharia
# ──────────────────────────────────────────────────────────────────────────────


def test_without_isolation_readonly_host_state_fails_and_isolation_fixes_it(
    tmp_path: Path,
) -> None:
    """Executor cru com XDG_STATE_HOME 0555 falha; com o ambiente do guard passa."""
    host_state = tmp_path / "host_state_readonly"
    host_state.mkdir()
    host_state.chmod(0o555)
    cache = tmp_path / "cache"

    probe = (
        "import os, pathlib, sys\n"
        "state = pathlib.Path(os.environ['XDG_STATE_HOME'])\n"
        "try:\n"
        "    (state / 'probe.txt').write_text('ok', encoding='utf-8')\n"
        "except OSError as exc:\n"
        "    print(exc)\n"
        "    sys.exit(3)\n"
    )

    raw_env = {"PATH": "/usr/bin:/bin", "XDG_STATE_HOME": str(host_state), CACHE_DIR_ENV: str(cache)}
    raw = subprocess.run(
        [sys.executable, "-c", probe], env=raw_env, capture_output=True, text=True
    )
    assert raw.returncode == 3, (raw.returncode, raw.stdout, raw.stderr)
    assert list(host_state.iterdir()) == []

    isolated_env = build_hermetic_env(tmp_path / "base", raw_env)
    try:
        isolated = subprocess.run(
            [sys.executable, "-c", probe], env=isolated_env, capture_output=True, text=True
        )
        assert isolated.returncode == 0, (isolated.returncode, isolated.stdout, isolated.stderr)
        marker = Path(isolated_env["XDG_STATE_HOME"]) / "probe.txt"
        assert marker.read_text(encoding="utf-8") == "ok"
    finally:
        cleanup_hermetic_env(isolated_env, raw_env)
    assert list(host_state.iterdir()) == []
