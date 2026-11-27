"""Testes unitários para as quatro melhorias estruturais do Needle MultiStack e AST Guard:
1. Varredura por Delta / Git Diff (audit_mode="delta" vs "full")
2. Anotações de Exceção e Supressão (needle-ignore / needle-ignore-next-line)
3. AST Semântica Real em JavaScript/TypeScript (XSS_INNER_HTML, sanitizadores, etc.)
4. Diagnósticos Acionáveis com Sugestões Canônicas (suggestion preenchida)
"""

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from agent_quality_guard.memory.needle_ast_guard import NeedleASTGuard, ASTViolation
from agent_quality_guard.orchestrator.multi_stack_runner import (
    MultiStackRunner,
    MultiStackViolation,
    RULE_SUGGESTIONS,
    _is_line_suppressed,
)


class TestNeedleMultiStack(unittest.TestCase):
    """Garante a integridade do pipeline multi-stack e das 4 melhorias de Alex."""

    def test_line_suppression_inline_and_next_line(self):
        """Testa supressão inline, na linha anterior e isolamento."""
        lines = [
            "const a = 1; // needle-ignore: XSS_INNER_HTML",
            "const b = 2;",
            "// needle-ignore-next-line: HARDCODED_SECRET",
            "const c = 3;",
            "# needle-ignore: SQL_INJECTION",
            "const d = 4;",
        ]
        # Linha 1 suprimida inline
        self.assertTrue(_is_line_suppressed("XSS_INNER_HTML", 1, lines))
        # Linha 2 NÃO suprimida por inline da linha 1
        self.assertFalse(_is_line_suppressed("XSS_INNER_HTML", 2, lines))
        # Linha 4 suprimida por needle-ignore-next-line na linha 3
        self.assertTrue(_is_line_suppressed("HARDCODED_SECRET", 4, lines))
        # Linha 6 suprimida por comentário isolado needle-ignore na linha 5
        self.assertTrue(_is_line_suppressed("SQL_INJECTION", 6, lines))

    def test_python_needle_ignore_suppression(self):
        """Testa se NeedleASTGuard respeita # needle-ignore e anotação ALL."""
        code_suppressed = (
            "def query_user(uid, db):\n"
            "    # needle-ignore: SQL_INJECTION\n"
            "    return db.execute(f\"SELECT * FROM users WHERE id = {uid}\")\n"
        )
        violations = NeedleASTGuard.scan_content(code_suppressed, "src/dao.py")
        self.assertEqual(len(violations), 0)

        code_inline = (
            "def query_user(uid, db):\n"
            "    return db.execute(f\"SELECT * FROM users WHERE id = {uid}\")  # needle-ignore: SQL_INJECTION\n"
        )
        violations_inline = NeedleASTGuard.scan_content(code_inline, "src/dao.py")
        self.assertEqual(len(violations_inline), 0)

        code_unsuppressed = (
            "def query_user(uid, db):\n"
            "    return db.execute(f\"SELECT * FROM users WHERE id = {uid}\")\n"
        )
        violations_real = NeedleASTGuard.scan_content(code_unsuppressed, "src/dao.py")
        self.assertEqual(len(violations_real), 1)
        self.assertIsNotNone(violations_real[0].suggestion)
        self.assertIn("placeholders", violations_real[0].suggestion)

    def test_semantic_js_ast_sanitization(self):
        """Verifica se AST semântica distingue innerHTML com escapeHtml de innerHTML vulnerável."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = Path(tmp_dir)
            site_dir = ws / "site" / "js"
            site_dir.mkdir(parents=True, exist_ok=True)

            # Arquivo com innerHTML seguro (usando escapeHtml)
            safe_js = (
                "function renderSafe(data) {\n"
                "  const el = document.getElementById('card');\n"
                "  el.innerHTML = `<h3>${escapeHtml(data.title)}</h3>`;\n"
                "}\n"
            )
            (site_dir / "safe.js").write_text(safe_js, encoding="utf-8")

            # Arquivo com innerHTML inseguro
            unsafe_js = (
                "function renderUnsafe(data) {\n"
                "  const el = document.getElementById('card');\n"
                "  el.innerHTML = `<h3>${data.rawUserInput}</h3>`;\n"
                "}\n"
            )
            (site_dir / "unsafe.js").write_text(unsafe_js, encoding="utf-8")

            res = MultiStackRunner.scan_js_ast(ws, "WEB_JS_FIREBASE", audit_mode="full")
            blocking = res.get("blocking", [])
            
            # Deve detectar apenas o unsafe.js
            blocking_files = [Path(b["file_path"]).name for b in blocking if b["rule_id"] == "XSS_INNER_HTML"]
            self.assertIn("unsafe.js", blocking_files)
            self.assertNotIn("safe.js", blocking_files)

    def test_js_ast_suppression_and_suggestions(self):
        """Verifica se supressão via // needle-ignore funciona em JS e sugestões são preenchidas."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = Path(tmp_dir)
            site_dir = ws / "site" / "js"
            site_dir.mkdir(parents=True, exist_ok=True)

            code = (
                "// needle-ignore: HARDCODED_SECRET\n"
                "const apiKey = 'AIzaSy123456789012345678901234567890123';\n"
                "function runDynamic() {\n"
                "  eval('1 + 1');\n"
                "}\n"
            )
            (site_dir / "test.js").write_text(code, encoding="utf-8")

            res = MultiStackRunner.scan_js_ast(ws, "WEB_JS_FIREBASE", audit_mode="full")
            blocking = res.get("blocking", [])
            rule_ids = [b["rule_id"] for b in blocking]

            # HARDCODED_SECRET foi suprimido
            self.assertNotIn("HARDCODED_SECRET", rule_ids)
            # eval não foi suprimido e deve conter sugestão
            self.assertIn("SECURITY_EVAL", rule_ids)
            eval_violation = next(b for b in blocking if b["rule_id"] == "SECURITY_EVAL")
            self.assertIsNotNone(eval_violation.get("suggestion"))
            self.assertIn("JSON.parse", eval_violation["suggestion"])

    def test_audit_mode_delta_vs_full_git(self):
        """Verifica se audit_mode='delta' restringe a varredura aos arquivos modificados no Git."""
        import subprocess
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = Path(tmp_dir)
            # Inicializa repo git
            subprocess.run(["git", "init"], cwd=str(ws), capture_output=True, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=str(ws), capture_output=True, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(ws), capture_output=True, check=True)

            site_dir = ws / "site" / "js"
            site_dir.mkdir(parents=True, exist_ok=True)

            # Arquivo legado com dívida técnica já comitado no histórico
            legacy_file = site_dir / "legacy_config.js"
            legacy_file.write_text("const oldKey = 'AIzaSy111111111111111111111111111111111';\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(ws), capture_output=True, check=True)
            subprocess.run(["git", "commit", "-m", "legacy"], cwd=str(ws), capture_output=True, check=True)

            # Novo arquivo da tarefa atual
            new_file = site_dir / "app.js"
            new_file.write_text("console.log('novo arquivo');\n", encoding="utf-8")

            # Em modo delta: apenas app.js deve ser varrido, legacy_config.js não deve entrar na varredura
            res_delta = MultiStackRunner.scan_js_ast(ws, "WEB_JS_FIREBASE", audit_mode="delta")
            blocking_delta = res_delta.get("blocking", [])
            delta_files = [b["file_path"] for b in blocking_delta]
            self.assertFalse(any("legacy_config.js" in f for f in delta_files))

            # Em modo full: legacy_config.js deve ser capturado
            res_full = MultiStackRunner.scan_js_ast(ws, "WEB_JS_FIREBASE", audit_mode="full")
            blocking_full = res_full.get("blocking", [])
            full_files = [b["file_path"] for b in blocking_full]
            self.assertTrue(any("legacy_config.js" in f for f in full_files))

    def test_error_handling_and_exceptions(self):
        """Verifica se tratamento de exceções e asserções de erro operam com segurança."""
        with self.assertRaises(TypeError):
            NeedleASTGuard.scan_content(None)  # type: ignore

    def test_file_level_suppressions_python_and_js(self):
        """Verifica diretivas globais de cabeçalho (# needle-ignore-file / // needle-ignore-all)."""
        # Python com needle-ignore-file
        py_code = (
            "# needle-ignore-file: SQL_INJECTION\n"
            "def query_all(db, val):\n"
            "    db.execute(f'SELECT * FROM tbl WHERE id = {val}')\n"
            "    db.execute(f'DELETE FROM tbl WHERE id = {val}')\n"
        )
        violations = NeedleASTGuard.scan_content(py_code, "src/service.py")
        self.assertEqual(len(violations), 0)

        # Python com needle-ignore-all
        py_all = (
            "# needle-ignore-all\n"
            "def query_all(db, val):\n"
            "    db.execute(f'SELECT * FROM tbl WHERE id = {val}')\n"
        )
        self.assertEqual(len(NeedleASTGuard.scan_content(py_all, "src/service.py")), 0)

        # JS com needle-ignore-file
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = Path(tmp_dir)
            js_dir = ws / "site" / "js"
            js_dir.mkdir(parents=True, exist_ok=True)
            js_file = js_dir / "eval_util.js"
            js_file.write_text(
                "// needle-ignore-file: SECURITY_EVAL\n"
                "function run(code) {\n"
                "  eval(code);\n"
                "}\n",
                encoding="utf-8"
            )
            res = MultiStackRunner.scan_js_ast(ws, "WEB_JS_FIREBASE", audit_mode="full")
            self.assertEqual(len(res.get("blocking", [])), 0)

    def test_ast_cache_functionality(self):
        """Verifica o cache thread-safe em memória de ASTs."""
        from agent_quality_guard.memory.ast_cache import get_cached_ast, clear_ast_cache, get_ast_cache_size
        clear_ast_cache()
        self.assertEqual(get_ast_cache_size(), 0)

        code = "def foo(): return 42\n"
        tree1 = get_cached_ast(code, "foo.py")
        self.assertIsNotNone(tree1)
        self.assertEqual(get_ast_cache_size(), 1)

        tree2 = get_cached_ast(code, "/absolute/path/to/other.py")
        self.assertIs(tree1, tree2)
        self.assertEqual(get_ast_cache_size(), 1)

        # Código com erro de sintaxe retorna None
        invalid_tree = get_cached_ast("def syntax error (", "invalid.py")
        self.assertIsNone(invalid_tree)

        clear_ast_cache()
        self.assertEqual(get_ast_cache_size(), 0)

    def test_canonical_path_normalization(self):
        """Verifica normalização de caminhos no diff_inspector."""
        from agent_quality_guard.core.diff_inspector import normalize_workspace_relpath
        ws = "/home/user/project"
        self.assertEqual(normalize_workspace_relpath("/home/user/project/src/a.py", ws), "src/a.py")
        self.assertEqual(normalize_workspace_relpath("./src/a.py", ws), "src/a.py")
        self.assertEqual(normalize_workspace_relpath("src\\a.py", ws), "src/a.py")
        self.assertEqual(normalize_workspace_relpath("src/a.py", ws), "src/a.py")

    def test_suite_budget_timeout(self):
        """Verifica orçamento de tempo limite em PytestChunkRunner."""
        from agent_quality_guard.orchestrator.pytest_chunk_runner import PytestChunkRunner
        # Com orçamento já expirado (max_total_timeout=0), deve abortar de forma controlada
        res = PytestChunkRunner.run_all_chunks(workspace_path=".", max_total_timeout=0, audit_mode="delta")
        self.assertFalse(res["pytest_success"])
        self.assertIn("excedido", str(res["chunks"]))


class TestNodeTsBunStack(unittest.TestCase):
    """Cobertura determinística da stack NODE_TS_BUN: detecção, runner real Bun/Node e varredura *.mjs.

    Sem mocks: cada cenário cria um workspace real em disco, executa subprocessos
    reais (node/bun) e observa efeitos colaterais reais (arquivos, código de saída).
    """

    @staticmethod
    def _write(root: Path, rel: str, content: str) -> Path:
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return p

    # ------------------------------------------------------------------ detecção
    def test_detect_stack_bun_lock(self):
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d)
            self._write(ws, "bun.lockb", "")
            self._write(ws, "package.json", '{"name": "x"}')
            self.assertEqual(MultiStackRunner.detect_stack(ws), "NODE_TS_BUN")

    def test_detect_stack_package_json_plus_mjs_suite(self):
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d)
            self._write(ws, "package.json", '{"name": "x"}')
            self._write(ws, "tests/sample.mjs", "export const x = 1;\n")
            self.assertEqual(MultiStackRunner.detect_stack(ws), "NODE_TS_BUN")

    def test_detect_stack_package_json_plus_test_script(self):
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d)
            self._write(
                ws,
                "package.json",
                json.dumps({"name": "x", "scripts": {"test": "node tests/run_all.mjs"}}),
            )
            self.assertEqual(MultiStackRunner.detect_stack(ws), "NODE_TS_BUN")

    def test_detect_stack_package_json_plus_ts_src(self):
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d)
            self._write(ws, "package.json", '{"name": "x"}')
            self._write(ws, "src/index.ts", "export const x: number = 1;\n")
            self.assertEqual(MultiStackRunner.detect_stack(ws), "NODE_TS_BUN")

    def test_detect_stack_plain_package_is_not_node_ts_bun(self):
        """package.json isolado (sem suíte/TS/bun) NÃO deve virar NODE_TS_BUN."""
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d)
            self._write(ws, "package.json", '{"name": "x", "dependencies": {}}')
            self.assertNotEqual(MultiStackRunner.detect_stack(ws), "NODE_TS_BUN")
            self.assertEqual(MultiStackRunner.detect_stack(ws), "NODE_JS_GENERIC")

    def test_detect_stack_empty_is_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(MultiStackRunner.detect_stack(Path(d)), "UNKNOWN")

    def test_detect_stack_python_capability_precedes_node_ts_bun(self):
        """Precedência: capability Python vence NODE_TS_BUN quando ambos batem (sem fingerprint)."""
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d)
            self._write(ws, "pyproject.toml", "[project]\nname = \"x\"\n")
            self._write(
                ws,
                "package.json",
                json.dumps({"name": "x", "scripts": {"test": "node tests/run_all.mjs"}}),
            )
            self.assertEqual(MultiStackRunner.detect_stack(ws), "PYTHON_GENERIC")

    # --------------------------------------------------------------- run_tests real
    def test_run_tests_node_ts_bun_run_all_mjs_success(self):
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d)
            tmp = ws / "_needle_tmp"
            tmp.mkdir()
            self._write(ws, "package.json", '{"name": "x", "type": "module"}')
            self._write(
                ws,
                "tests/run_all.mjs",
                "import assert from 'node:assert';\n"
                "assert.strictEqual(1 + 1, 2);\n"
                "assert.deepStrictEqual([1, 2].map((n) => n * 2), [2, 4]);\n"
                "console.log('SUÍTES: 2/2 passaram');\n",
            )
            res = MultiStackRunner.run_tests(ws, "NODE_TS_BUN", tmp)
            self.assertTrue(res["passed"], res["summary"])
            self.assertEqual(res["total_passed"], 2)
            self.assertEqual(res["total_failed"], 0)
            self.assertEqual(res["failure_details"], [])

    def test_run_tests_node_ts_bun_failing_suite_is_detected(self):
        """Asserção real falha -> subprocesso devolve código != 0 e o runner reprova."""
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d)
            tmp = ws / "_needle_tmp"
            tmp.mkdir()
            self._write(ws, "package.json", '{"name": "x", "type": "module"}')
            self._write(
                ws,
                "tests/run_all.mjs",
                "import assert from 'node:assert';\n"
                "try {\n"
                "  assert.strictEqual(1, 2, 'falha real esperada');\n"
                "  console.log('SUÍTES: 1/1 passaram');\n"
                "} catch (e) {\n"
                "  console.log('SUÍTES: 0/1 passaram');\n"
                "  process.exit(1);\n"
                "}\n",
            )
            res = MultiStackRunner.run_tests(ws, "NODE_TS_BUN", tmp)
            self.assertFalse(res["passed"])
            self.assertEqual(res["total_failed"], 1)
            self.assertTrue(res["failure_details"])

    def test_run_tests_node_ts_bun_propagates_isolated_tmpdir(self):
        """Prova real: TMPDIR do filho é subdiretório próprio, existente e gravável.

        Contrato do isolamento hermético: a raiz é criada DENTRO do diretório do
        chamador, e ``TMPDIR`` aponta para ``<raiz>/tmp`` — nunca o próprio
        diretório do chamador nem o ``TMPDIR`` do hospedeiro. O probe grava um
        marcador dentro do TMPDIR recebido: se o diretório não existisse ou não
        fosse gravável, o subprocesso falharia e a suíte não passaria.
        """
        host_tmpdir = os.environ.get("TMPDIR")
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d)
            tmp = ws / "needle_isolated_tmp"
            tmp.mkdir()
            self._write(ws, "package.json", '{"name": "x", "type": "module"}')
            self._write(
                ws,
                "tests/run_all.mjs",
                "import { realpathSync, statSync, writeFileSync } from 'node:fs';\n"
                "import { join } from 'node:path';\n"
                "const dir = process.env.TMPDIR || '';\n"
                "if (!statSync(dir).isDirectory()) throw new Error('TMPDIR nao e diretorio');\n"
                "const marker = join(dir, 'probe_marker.txt');\n"
                "writeFileSync(marker, 'ok');\n"
                "writeFileSync('tmpdir_probe.txt', [dir, realpathSync(dir), realpathSync(marker)].join('\\n'));\n"
                "console.log('SUÍTES: 1/1 passaram');\n",
            )
            res = MultiStackRunner.run_tests(ws, "NODE_TS_BUN", tmp)
            self.assertTrue(res["passed"], res["summary"])
            raw_dir, resolved_dir, resolved_marker = (ws / "tmpdir_probe.txt").read_text(
                encoding="utf-8"
            ).split("\n")
            probe = Path(resolved_dir)
            self.assertTrue(probe.is_absolute(), resolved_dir)
            self.assertEqual(probe, Path(probe).resolve())
            self.assertEqual(probe.name, "tmp")
            self.assertNotEqual(str(probe), str(tmp))
            self.assertTrue(probe.is_relative_to(tmp), f"{probe} fora de {tmp}")
            self.assertEqual(Path(resolved_marker).parent, probe)
            self.assertNotEqual(str(probe), host_tmpdir or "")

    def test_run_tests_node_ts_bun_isolates_home_and_xdg(self):
        """Contrato hermético também no caso Node: HOME/XDG_* não vêm do hospedeiro."""
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d)
            tmp = ws / "needle_isolated_tmp"
            tmp.mkdir()
            self._write(ws, "package.json", '{"name": "x", "type": "module"}')
            self._write(
                ws,
                "tests/run_all.mjs",
                "import { writeFileSync } from 'node:fs';\n"
                "const keys = ['HOME','XDG_CONFIG_HOME','XDG_STATE_HOME','XDG_DATA_HOME',"
                "'XDG_RUNTIME_DIR','XDG_CACHE_HOME','TMPDIR'];\n"
                "writeFileSync('env_probe.json', JSON.stringify("
                "Object.fromEntries(keys.map((k) => [k, process.env[k] || null]))));\n"
                "console.log('SUÍTES: 1/1 passaram');\n",
            )
            res = MultiStackRunner.run_tests(ws, "NODE_TS_BUN", tmp)
            self.assertTrue(res["passed"], res["summary"])
            probe = json.loads((ws / "env_probe.json").read_text(encoding="utf-8"))
            root = Path(probe["HOME"]).parent
            self.assertTrue(root.name.startswith("hermetic-"), root)
            self.assertNotEqual(probe["HOME"], os.environ.get("HOME"))
            for key in (
                "HOME",
                "XDG_CONFIG_HOME",
                "XDG_STATE_HOME",
                "XDG_DATA_HOME",
                "XDG_RUNTIME_DIR",
                "TMPDIR",
            ):
                self.assertEqual(Path(probe[key]).parent, root, key)
            self.assertTrue(probe["XDG_CACHE_HOME"], "cache do guard ausente")

    def test_run_tests_node_ts_bun_node_test_cascade(self):
        """Sem run_all.mjs nem scripts.test -> cascata `node --test tests/*.mjs` (TAP)."""
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d)
            tmp = ws / "_needle_tmp"
            tmp.mkdir()
            self._write(ws, "package.json", '{"name": "x", "type": "module"}')
            self._write(
                ws,
                "tests/math.test.mjs",
                "import test from 'node:test';\n"
                "import assert from 'node:assert';\n"
                "test('soma', () => { assert.strictEqual(2 + 3, 5); });\n",
            )
            res = MultiStackRunner.run_tests(ws, "NODE_TS_BUN", tmp)
            self.assertTrue(res["passed"], res["summary"])
            self.assertGreaterEqual(res["total_passed"], 1)
            self.assertEqual(res["total_failed"], 0)

    def test_run_tests_node_ts_bun_without_any_runner_must_fail_fast(self):
        """INVARIANTE (§5): workspace NODE_TS_BUN sem suíte executável NÃO pode ser aprovado.

        Sem `tests/run_all.mjs`, sem `scripts.test`, sem lock/bunfig do Bun e sem
        `tests/*.mjs`, não existe runner algum. Aprovar com zero testes viola a
        política "workspace sem testes = REJECTED" (o caminho Python devolve
        "Nenhum teste coletado"). O runner deve reprovar (passed=False).
        """
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d)
            tmp = ws / "_needle_tmp"
            tmp.mkdir()
            self._write(ws, "package.json", '{"name": "x", "type": "module"}')
            self._write(ws, "src/index.ts", "export const x: number = 1;\n")
            res = MultiStackRunner.run_tests(ws, "NODE_TS_BUN", tmp)
            self.assertFalse(
                res["passed"],
                "run_tests aprovou um workspace NODE_TS_BUN sem nenhum teste executável: "
                f"{res['summary']!r}",
            )

    def test_parse_node_test_counts_formats(self):
        """Formatos suportados: SUÍTES X/Y (consolidado), bun pass/fail e TAP # pass/# fail."""
        self.assertEqual(
            MultiStackRunner._parse_node_test_counts("SUÍTES: 3/5 passaram", True), (3, 2)
        )
        self.assertEqual(
            MultiStackRunner._parse_node_test_counts(" 12 pass\n 1 fail\n", False), (12, 1)
        )
        self.assertEqual(
            MultiStackRunner._parse_node_test_counts("# pass 7\n# fail 0\n", True), (7, 0)
        )
        # Fallback sem contadores: código de saída decide
        self.assertEqual(MultiStackRunner._parse_node_test_counts("sem contadores", False), (0, 1))
        self.assertEqual(MultiStackRunner._parse_node_test_counts("sem contadores", True), (0, 0))

    def test_parse_node_test_counts_unicode_tap_symbols(self):
        """Reporter spec de Node 18+/22+ emite símbolos unicode (ℹ/✔/✖) no lugar de '#'.

        O regex TAP deve casar os três grafias (``#``, ``ℹ`` e ``✔``/``✖``) com
        IGNORECASE, sem confundir com o formato Bun (dígitos ANTES de 'pass').
        """
        # Reporter spec moderno: "ℹ pass 12" / "ℹ fail 1"
        self.assertEqual(
            MultiStackRunner._parse_node_test_counts("ℹ pass 12\nℹ fail 1\n", False),
            (12, 1),
        )
        # Checkmarks de subteste: "✔ pass 3" / "✖ fail 2"
        self.assertEqual(
            MultiStackRunner._parse_node_test_counts("✔ pass 3\n✖ fail 2\n", False),
            (3, 2),
        )
        # Case-insensitive: "ℹ PASS 4" / "✖ FAIL 1" (reporters podem variar caixa)
        self.assertEqual(
            MultiStackRunner._parse_node_test_counts("ℹ PASS 4\n✖ FAIL 1\n", False),
            (4, 1),
        )
        # TAP canônico com diagnóstico YAML real de falha (não confunde com Bun)
        tap_with_diag = (
            "TAP version 13\n"
            "not ok 1 - falha esperada\n"
            "  ---\n"
            "  duration_ms: 1.2\n"
            "  ...\n"
            "1..1\n"
            "# tests 1\n"
            "# pass 0\n"
            "# fail 1\n"
        )
        self.assertEqual(
            MultiStackRunner._parse_node_test_counts(tap_with_diag, False),
            (0, 1),
        )

    def test_node_test_cascade_cmd_forces_tap_reporter(self):
        """O caminho ``node --test`` deve passar ``--test-reporter=tap`` na linha real.

        Seam legítimo tipo transport-recorder: um shim ``node`` REAL no PATH
        grava os argv e repassa ao binário verdadeiro via ``exec`` — nenhum
        mock, o subprocesso de teste roda de verdade e o argv observado prova
        que o reporter TAP foi forçado (estável entre majors do Node).
        """
        real_node = shutil.which("node")
        if not real_node:  # pragma: no cover - ambiente sem Node
            self.skipTest("node ausente no ambiente")

        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            ws = base / "ws"
            tmp = base / "_needle_tmp"
            shim_dir = base / "shim"
            shim_dir.mkdir()
            argv_log = base / "node_argv.log"

            # Shim que registra argv e delega ao node real (recorder transparente).
            shim = shim_dir / "node"
            shim.write_text(
                "#!/bin/sh\n"
                f"printf '%s\\n' \"$@\" > {argv_log}\n"
                f"exec {real_node} \"$@\"\n",
                encoding="utf-8",
            )
            shim.chmod(0o755)

            tmp.mkdir()
            self._write(ws, "package.json", '{"name": "x", "type": "module"}')
            self._write(
                ws,
                "tests/math.test.mjs",
                "import test from 'node:test';\n"
                "import assert from 'node:assert';\n"
                "test('soma', () => { assert.strictEqual(2 + 3, 5); });\n",
            )

            old_path = os.environ.get("PATH", "")
            os.environ["PATH"] = f"{shim_dir}{os.pathsep}{old_path}"
            try:
                res = MultiStackRunner.run_tests(ws, "NODE_TS_BUN", tmp)
            finally:
                os.environ["PATH"] = old_path

            self.assertTrue(res["passed"], res["summary"])
            argv_lines = argv_log.read_text(encoding="utf-8").splitlines()
            self.assertIn("--test", argv_lines)
            self.assertIn("--test-reporter=tap", argv_lines)
            # O arquivo de teste real entra na linha de comando (não stub interno).
            self.assertTrue(
                any(line.endswith("math.test.mjs") for line in argv_lines),
                argv_lines,
            )

    # ------------------------------------------------------------ scan_js_ast *.mjs
    def test_scan_js_ast_collects_mjs_production_files(self):
        """A varredura NODE_TS_BUN deve coletar arquivos de produção `.mjs` (gap fechado)."""
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d)
            self._write(ws, "package.json", '{"name": "x"}')
            self._write(
                ws,
                "src/danger.mjs",
                "export function run(code) {\n  return eval(code);\n}\n",
            )
            res = MultiStackRunner.scan_js_ast(ws, "NODE_TS_BUN", audit_mode="full")
            rule_ids = [b["rule_id"] for b in res.get("blocking", [])]
            self.assertIn("SECURITY_EVAL", rule_ids)

    def test_scan_js_ast_excludes_mjs_test_files(self):
        """Arquivos sob `tests/` (incluindo `.mjs`) não podem ser tratados como produção."""
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d)
            self._write(ws, "package.json", '{"name": "x"}')
            self._write(
                ws,
                "tests/evil.test.mjs",
                "export function run(code) { return eval(code); }\n",
            )
            res = MultiStackRunner.scan_js_ast(ws, "NODE_TS_BUN", audit_mode="full")
            self.assertEqual(res.get("blocking", []), [])


if __name__ == "__main__":
    unittest.main()
