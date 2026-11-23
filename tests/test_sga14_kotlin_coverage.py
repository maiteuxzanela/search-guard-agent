"""TICKET-SGA-14 (Fase B) — Cobertura Kotlin real.

Invariantes exercitados SEM mock/stub:
- `detekt` é o runner principal; ausência do binário é declarada (`skipped`),
  nunca simulada;
- parser do relatório XML do detekt é função pura sobre uma amostra real
  (checkstyle), com bloqueio/alerta, linha/coluna e entidades XML;
- `gradlew lint` só roda com opt-in (`JEV_KOTLIN_GRADLE_LINT=1`) E SDK; nenhum
  teste executa Gradle de verdade;
- Kotlin detectado SEM analisador executado ⇒ veredito no máximo
  `INCONCLUSIVE`, jamais `VERIFIED_PASS`;
- Tree-Sitter reporta honestamente `languages_skipped`/`languages_parsed`.

Os testes dependentes de binário/gramática usam `pytest.mark.skip` quando o
recurso está ausente (ou presente, no caso do caminho "sem analisador"). Os
dublês de sistema (binário `detekt` que falha) são executáveis reais de shell,
nunca `unittest.mock`.
"""

import asyncio
import os
import shutil
from pathlib import Path

import pytest

from agent_quality_guard.mcp_server import _kotlin_coverage_fields, _quality_guard_core
from agent_quality_guard.memory.tree_sitter_guard import MAX_FILE_BYTES, TreeSitterGuard
from agent_quality_guard.orchestrator.multi_stack_runner import MultiStackRunner


def _write(root: Path, rel: str, content: str) -> Path:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


# Amostra real do formato checkstyle emitido pelo detekt (`--report xml:...`).
DETEKT_XML_SAMPLE = """<?xml version="1.0" encoding="UTF-8"?>
<checkstyle version="4.3">
  <file name="src/main/App.kt">
    <error line="12" column="5" severity="error"
           message="Function &quot;foo&quot; is too long &amp; complex"
           source="detekt.complexity.LongMethod" />
    <error line="20" column="9" severity="warning"
           message="Magic number"
           source="detekt.style.MagicNumber" />
    <error line="30" column="1" severity="info"
           message="Informational only"
           source="detekt.style.Info" />
  </file>
</checkstyle>
"""


# ── Item 1 (parcial) / Item 5.1: parser XML puro do detekt ────────────────────


def test_detekt_xml_parser_classifies_error_and_warning(tmp_path: Path):
    violations = MultiStackRunner._parse_detekt_xml(tmp_path, DETEKT_XML_SAMPLE)
    by_rule = {v.rule_id: v for v in violations}

    assert by_rule["DETEKT_LONGMETHOD"].category == "lint_error"
    assert by_rule["DETEKT_MAGICNUMBER"].category == "lint_warning"
    assert by_rule["DETEKT_INFO"].category == "lint_warning"
    assert len(violations) == 3

    error = by_rule["DETEKT_LONGMETHOD"]
    assert error.file_path == "src/main/App.kt"
    assert error.line_number == 12
    assert error.column_number == 5
    # Entidades XML foram decodificadas pelo parser (não vaza `&amp;`).
    assert '"foo"' in error.message
    assert "&" in error.message
    assert "&amp;" not in error.message


def test_detekt_xml_parser_rejects_malformed_xml(tmp_path: Path):
    with pytest.raises(Exception):
        MultiStackRunner._parse_detekt_xml(tmp_path, "<checkstyle><file name='a.kt'>")


# ── Item 3 (parcial): detecção/contagem de fontes Kotlin ──────────────────────


def test_detect_capabilities_counts_kotlin_sources(tmp_path: Path):
    _write(tmp_path, "build.gradle.kts", "plugins {}\n")
    _write(tmp_path, "src/main/A.kt", "fun a(): Int { return 1 }\n")
    _write(tmp_path, "src/main/B.kt", "fun b(): Int { return 2 }\n")

    capabilities = MultiStackRunner.detect_capabilities(tmp_path)

    assert capabilities["kotlin_sources_count"] == 2  # `.kts` não é fonte contada
    assert "ANDROID_GRADLE" in capabilities["detected_stacks"]
    # Stack primária permanece intocada: Gradle não vira stack executável.
    assert capabilities["stack"] == "UNKNOWN"


def test_kotlin_sources_exclude_gradle_cache_and_build_dirs(tmp_path: Path):
    _write(tmp_path, "app/src/main/Main.kt", "fun main() {}\n")
    _write(tmp_path, "build.gradle.kts", "plugins {}\n")
    # Caches de ferramentas e artefatos de build não são código-fonte.
    _write(tmp_path, ".gradle-home/caches/x/GeneratedAccessor.kt", "fun g() {}\n")
    _write(tmp_path, "build/gen/Generated.kt", "fun h() {}\n")

    capabilities = MultiStackRunner.detect_capabilities(tmp_path)
    result = MultiStackRunner.run_native_bridge(tmp_path, "UNKNOWN", audit_mode="full")

    assert capabilities["kotlin_sources_count"] == 1
    assert result["kotlin_sources_count"] == 1


# ── Item 2 / Item 5.2: bridge declara detekt ausente sem bloquear ─────────────


def _kotlin_fixture(root: Path) -> None:
    _write(root, "build.gradle.kts", 'plugins { kotlin("jvm") version "1.9.0" }\n')
    _write(root, "src/main/A.kt", "fun a(): Int { return 1 }\n")
    _write(root, "src/main/B.kt", "fun b(): Int { return 2 }\n")


def test_bridge_detekt_absent_declares_skip_without_blocking(tmp_path: Path):
    if shutil.which("detekt"):
        pytest.skip("detekt presente no host; caminho de ausência não testável sem mock")
    _kotlin_fixture(tmp_path)

    result = MultiStackRunner.run_native_bridge(tmp_path, "UNKNOWN", audit_mode="full")

    assert result["kotlin_sources_count"] == 2
    assert result["kotlin_analyzed"] is False
    detekt_status = result["kotlin_runner_status"]["detekt"]
    assert detekt_status.startswith("skipped")
    assert "detekt ausente" in detekt_status
    detekt_tool = next(tool for tool in result["tools"] if tool["tool"] == "detekt")
    assert detekt_tool["status"] == "skipped"
    assert result["blocking"] == []


# ── Item 4 (parcial): política pura de cobertura Kotlin ───────────────────────


def test_kotlin_policy_no_analyzer_produces_actionable_inconclusive_reason():
    fields, reason = _kotlin_coverage_fields(
        {"kotlin_sources_count": 3, "kotlin_analyzed": False},
        {"languages": ["kotlin"], "languages_skipped": ["kotlin"], "languages_parsed": []},
    )

    assert fields["kotlin_sources_count"] == 3
    assert fields["kotlin_analyzed"] is False
    assert reason is not None
    assert "detekt" in reason
    assert "gramática" in reason
    assert fields["kotlin_runner_status"]["tree_sitter"].startswith("skipped")


def test_kotlin_policy_counts_tree_sitter_grammar_as_analyzer():
    fields, reason = _kotlin_coverage_fields(
        {"kotlin_sources_count": 1, "kotlin_analyzed": False},
        {
            "languages": ["kotlin"],
            "languages_skipped": [],
            "languages_parsed": ["kotlin"],
            "kotlin_sources_parsed": 1,
        },
    )

    assert fields["kotlin_analyzed"] is True
    assert reason is None


def test_response_schema_exposes_safe_kotlin_defaults():
    from agent_quality_guard.core.schemas import AgentQualityGuardResponse

    model_fields = AgentQualityGuardResponse.model_fields
    assert model_fields["kotlin_sources_count"].default == 0
    assert model_fields["kotlin_analyzed"].default is False
    assert "kotlin_runner_status" in model_fields


# ── Item 5.3: veredito INCONCLUSIVO quando não há analisador Kotlin ───────────


def test_verdict_inconclusive_when_kotlin_has_no_analyzer(tmp_path: Path):
    if shutil.which("detekt"):
        pytest.skip("detekt presente no host; caminho 'sem analisador' não testável")

    _write(tmp_path, "tests/test_ok.py", "def test_ok():\n    assert 1 + 1 == 2\n")
    _write(tmp_path, "build.gradle.kts", "plugins {}\n")
    # Arquivo `.kt` acima do limite do Tree-Sitter: a gramática existe, mas NÃO
    # analisa este arquivo. Assim o caminho "sem analisador efetivo" é real e
    # determinístico, sem mock.
    huge = tmp_path / "src/main/Huge.kt"
    huge.parent.mkdir(parents=True, exist_ok=True)
    huge.write_bytes(b"//" + b"x" * (MAX_FILE_BYTES + 16))

    response = asyncio.run(_quality_guard_core(workspace=str(tmp_path), audit_mode="delta"))

    assert response["kotlin_sources_count"] == 1
    assert response["kotlin_analyzed"] is False
    assert response["passed"] is False
    assert response["status"] == "REJECTED"
    assert response["verdict_state"] == "INCONCLUSIVE"
    assert response["verdict_state"] != "VERIFIED_PASS"
    combined = " ".join(response["inconclusive_reasons"]) + " " + response["message"]
    assert "detekt" in combined
    assert "gramática" in combined


# ── Item 5.4: gate do gradlew lint (opt-in + SDK), sem executar Gradle ────────


def _gradle_fixture(root: Path) -> None:
    _write(root, "build.gradle.kts", "plugins {}\n")
    gradlew = root / "gradlew"
    gradlew.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    gradlew.chmod(0o755)


def test_gradle_lint_skipped_without_optin_even_with_sdk(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("JEV_KOTLIN_GRADLE_LINT", raising=False)
    monkeypatch.setenv("ANDROID_HOME", "/usr/lib/android-sdk")
    _gradle_fixture(tmp_path)

    result = MultiStackRunner.run_native_bridge(tmp_path, "UNKNOWN", audit_mode="full")

    status = result["kotlin_runner_status"]["gradle_lint"]
    assert status.startswith("skipped")
    assert "opt-in" in status
    assert not (tmp_path / "app" / "build").exists()


def test_gradle_lint_skipped_with_optin_but_no_sdk(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("JEV_KOTLIN_GRADLE_LINT", "1")
    monkeypatch.delenv("ANDROID_HOME", raising=False)
    monkeypatch.delenv("ANDROID_SDK_ROOT", raising=False)
    _gradle_fixture(tmp_path)

    result = MultiStackRunner.run_native_bridge(tmp_path, "UNKNOWN", audit_mode="full")

    status = result["kotlin_runner_status"]["gradle_lint"]
    assert status.startswith("skipped")
    assert "SDK" in status
    # Nenhum artefato de build: o Gradle nunca foi executado.
    assert not (tmp_path / "build").exists()
    assert not (tmp_path / "app" / "build").exists()


# ── Item 5.5 / Item 3: Tree-Sitter Kotlin honesto ────────────────────────────


def test_tree_sitter_kotlin_reports_skipped_when_grammar_absent(tmp_path: Path):
    _write(tmp_path, "Main.kt", "fun main() {}\n")

    if TreeSitterGuard.get_parser("kotlin") is not None:
        pytest.skip(
            "gramática Kotlin disponível via tree_sitter_language_pack; "
            "ausência não testável sem mock"
        )

    report = TreeSitterGuard.scan_workspace_report(tmp_path, audit_mode="full")
    assert "kotlin" in report["languages_skipped"]
    assert "grammar_unavailable" in report["skip_reasons"]


def test_tree_sitter_kotlin_parsed_when_grammar_available(tmp_path: Path):
    _write(tmp_path, "Main.kt", "fun main() {}\n")

    if TreeSitterGuard.get_parser("kotlin") is None:
        pytest.skip("gramática Kotlin ausente; `languages_skipped` cobre o caso oposto")

    report = TreeSitterGuard.scan_workspace_report(tmp_path, audit_mode="full")
    assert "kotlin" in report["languages"]
    assert "kotlin" in report["languages_parsed"]
    assert "kotlin" not in report["languages_skipped"]


def test_tree_sitter_kotlin_does_not_count_tool_cache_sources(tmp_path: Path):
    """Caches de ferramenta (`.gradle-home`, `.kotlin`) não são fonte do projeto.

    A bridge Kotlin (`_kotlin_source_files`) já os exclui; o contador do
    Tree-Sitter (`kotlin_sources_parsed`) precisa concordar, senão 360 accessors
    gerados declaram cobertura que não existe (TICKET-SGA-14).
    """
    _write(tmp_path, "src/main/Real.kt", "fun real(): Int { return 1 }\n")
    _write(tmp_path, ".gradle-home/caches/gen/GeneratedAccessor.kt", "fun g(): Int { return 2 }\n")
    _write(tmp_path, ".kotlin/sessions/GeneratedSession.kt", "fun h(): Int { return 3 }\n")

    if TreeSitterGuard.get_parser("kotlin") is None:
        pytest.skip("gramática Kotlin ausente; contagem não exercitável")

    report = TreeSitterGuard.scan_workspace_report(tmp_path, audit_mode="full")

    assert report["kotlin_sources_parsed"] == 1
    assert report["files_scanned"] == 1


def test_verdict_does_not_use_tool_cache_kotlin_as_source_coverage(tmp_path: Path):
    """Prova do buraco: cache `.kt` NÃO pode mascarar fonte real não analisada.

    O único `.kt` real excede o limite do Tree-Sitter (fica fora da Camada 4);
    um `.kt` pequeno em `.gradle-home` é parseável. A cobertura Kotlin real é
    ZERO, então ``kotlin_analyzed`` tem de ser False e o motivo acionável
    (detekt/gramática) presente — nunca "1 fonte analisada" de cache.
    """
    if shutil.which("detekt"):
        pytest.skip("detekt presente no host; caminho 'sem analisador' não testável")

    _write(tmp_path, "tests/test_ok.py", "def test_ok():\n    assert 1 + 1 == 2\n")
    _write(tmp_path, "build.gradle.kts", "plugins {}\n")
    huge = tmp_path / "src/main/Huge.kt"
    huge.parent.mkdir(parents=True, exist_ok=True)
    huge.write_bytes(b"//" + b"x" * (MAX_FILE_BYTES + 16))
    _write(
        tmp_path,
        ".gradle-home/caches/gen/GeneratedAccessor.kt",
        "fun generated(): Int { return 0 }\n",
    )

    response = asyncio.run(_quality_guard_core(workspace=str(tmp_path), audit_mode="delta"))

    assert response["passed"] is False
    assert response["verdict_state"] == "INCONCLUSIVE"
    assert response["kotlin_analyzed"] is False
    combined = " ".join(response["inconclusive_reasons"]) + " " + response["message"]
    assert "detekt" in combined or "gramática" in combined


# ── Item 5.6: integração real com detekt (skip honesto se ausente) ───────────


def test_detekt_real_integration_when_available(tmp_path: Path):
    if not shutil.which("detekt"):
        pytest.skip("detekt ausente no host")

    _write(tmp_path, "build.gradle.kts", "plugins {}\n")
    _write(tmp_path, "src/main/A.kt", "fun a(): Int { return 42 }\n")

    result = MultiStackRunner.run_native_bridge(tmp_path, "UNKNOWN", audit_mode="full")

    assert result["kotlin_analyzed"] is True
    assert result["kotlin_runner_status"]["detekt"].startswith("executed")
    assert not (tmp_path / "build").exists()  # relatório foi para /tmp


# ── Item 5.7: anti-gaming — rc≠0 SEM relatório válido não aprova ──────────────


def test_detekt_outcome_no_valid_report_is_tool_error_and_not_analyzed():
    status, detail, analyzed = MultiStackRunner._detekt_run_outcome(2, False)

    assert status == "error"
    assert analyzed is False
    assert detail is not None and "rc=2" in detail

    fields, reason = _kotlin_coverage_fields(
        {"kotlin_sources_count": 1, "kotlin_analyzed": analyzed}, None
    )
    assert fields["kotlin_analyzed"] is False
    assert reason is not None


def test_detekt_outcome_with_valid_report_is_executed_even_on_nonzero_rc():
    status, detail, analyzed = MultiStackRunner._detekt_run_outcome(1, True)

    assert status == "executed"
    assert analyzed is True
    assert detail is None


def test_broken_detekt_binary_is_critical_and_never_analyzed(tmp_path: Path, monkeypatch):
    if shutil.which("detekt"):
        pytest.skip("detekt real presente; resolução do binário seria ambígua")

    # Executável REAL de shell que falha sem gerar relatório (não é mock Python).
    fake_bin = tmp_path / "fakebin"
    fake_bin.mkdir()
    detekt = fake_bin / "detekt"
    detekt.write_text("#!/bin/sh\nexit 2\n", encoding="utf-8")
    detekt.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}")

    _kotlin_fixture(tmp_path)
    result = MultiStackRunner.run_native_bridge(tmp_path, "PYTHON_GENERIC", audit_mode="delta")

    detekt_tool = next(tool for tool in result["tools"] if tool["tool"] == "detekt")
    assert detekt_tool["status"] == "error"
    assert "detekt" in result["critical_failures"]
    assert result["kotlin_analyzed"] is False
    assert any("detekt" in reason for reason in result["inconclusive_reasons"])


def test_verdict_inconclusive_when_detekt_crashes_without_report(tmp_path: Path, monkeypatch):
    """Anti-gaming ponta-a-ponta: detekt rc≠0 SEM relatório ⇒ INCONCLUSIVE.

    O parser/outcome e a bridge já são testados isoladamente; aqui provamos que o
    veredito FINAL nunca aprova quando o runner Kotlin falha de forma operacional,
    mesmo com a suíte Python verde.
    """
    if shutil.which("detekt"):
        pytest.skip("detekt real presente; resolução do binário seria ambígua")

    fake_bin = tmp_path / "fakebin"
    fake_bin.mkdir()
    detekt = fake_bin / "detekt"
    detekt.write_text("#!/bin/sh\nexit 2\n", encoding="utf-8")
    detekt.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}")

    _write(tmp_path, "tests/test_ok.py", "def test_ok():\n    assert 2 + 2 == 4\n")
    _kotlin_fixture(tmp_path)

    response = asyncio.run(_quality_guard_core(workspace=str(tmp_path), audit_mode="delta"))

    assert response["passed"] is False
    assert response["status"] == "REJECTED"
    assert response["verdict_state"] == "INCONCLUSIVE"
    assert response["verdict_state"] != "VERIFIED_PASS"
    assert response["kotlin_sources_count"] == 2
    # O detekt (runner principal) falhou de forma operacional. ``kotlin_analyzed``
    # pode ser True se a gramática Tree-Sitter também cobriu os `.kt` neste host —
    # o que NÃO pode acontecer é o veredito aprovar: a falha crítica do runner
    # principal força INCONCLUSIVE.
    assert response["kotlin_runner_status"]["detekt"].startswith("error")
    combined = " ".join(response["inconclusive_reasons"]) + " " + response["message"]
    assert "detekt" in combined
