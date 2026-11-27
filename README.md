# 🛡️ search-guard-agent

[![npm version](https://img.shields.io/npm/v/search-guard-agent.svg?color=cb3837&style=flat-square)](https://www.npmjs.com/package/search-guard-agent)
[![MCP Standard](https://img.shields.io/badge/MCP-Standard%20stdio-blue.svg?style=flat-square)](https://modelcontextprotocol.io/)
[![100% Deterministic](https://img.shields.io/badge/Validation-100%25%20Deterministic-brightgreen.svg?style=flat-square)]()
[![Zero ML Overhead](https://img.shields.io/badge/Inference-Zero%20GPU%20%2F%20Zero%20ML-success.svg?style=flat-square)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](./LICENSE)

**search-guard-agent** is a 100% deterministic, zero-ML code-verification and
surgical-search engine delivered as a Model Context Protocol (MCP) server. It
safeguards autonomous AI agent workflows (Claude Desktop, Cursor, OpenCode,
Codex) with two canonical tools:

- **`cirurgic_search`** — hybrid AST + Ripgrep + RRF code search with strict
  context-budget control.
- **`agent_quality_guard`** — a fail-fast, multi-layer delivery-verification
  pipeline that runs real test suites, AST security guards, the project's own
  compiler/linter toolchain, and universal Tree-Sitter meta-rules.

```bash
# Run universally via NPX (Node/Bun):
npx -y search-guard-agent

# Or add to Claude Desktop / Cursor / OpenCode MCP config:
# { "command": "npx", "args": ["-y", "search-guard-agent"] }
```

It prevents the most common failure modes of AI code generation —
**over-mocking**, **fabricated tests**, **type-contract breakage**, **silent
error swallows**, and **security vulnerabilities** — before code reaches
production or remote repositories.

> **📦 Migration notice:** the standalone NPM packages `cirurgic-search-mcp`
> and `agent-quality-guard` are **deprecated** in favor of this unified
> package. Existing installs keep working, but all new features land here.
> See [Migration](#-migration-from-legacy-packages) below.

---

## ⚡ Key Highlights

- **100% Deterministic:** Zero probabilistic inference, zero neural
  hallucinations, zero GPU/VRAM requirement.
- **Explicit Verdict & Applicability Model:** Distinguishes real verification
  (`VERIFIED_PASS`, `VERIFIED_FAIL`) from unverified states (`INCONCLUSIVE`,
  `NOT_APPLICABLE`, `EMERGENCY_RELEASE`). Never reports `passed: true` without
  executed evidence, and never fabricates test counts or hides unexecuted layers
  behind silent `0` violations.
- **Capability-Based Polyglot Detection:** Detects stacks and monorepo workspace
  packages directly from project manifests (`pyproject.toml`, `package.json`,
  `tsconfig.json`, `Cargo.toml`, `go.mod`, `pubspec.yaml`, lockfiles, and test
  scripts) — with zero hardcoded repository names.
- **Fail-Fast Anti-Mock:** Enforces real dependencies in production code and
  test suites. Detects synthetic fixtures and mock gaming.
- **Native Toolchain Bridge (600s Budget):** Orchestrates the native toolchain
  of the project (`tsc`, `eslint`, `biome`, `ruff`, `mypy`, `clippy`, `go vet`,
  `flutter analyze`) with a generous 600-second execution timeout and explicit
  per-layer execution/skip reporting.
- **Universal Tree-Sitter AST Meta-Rules:** Language-agnostic syntactic
  inspection detecting SQL injection, command execution, hardcoded
  credentials, floating promises, and silent catch blocks.
- **Resistance Circuit Breaker:** Built-in 5-attempt circuit breaker with
  deterministic emergency release to eliminate agent retry deadlocks.
- **Configurable Exclusions:** Workspace-level `.cirurgicignore` plus a
  per-call `exclude_patterns` parameter keep credentials, vendored code and
  generated artifacts out of every scan.
- **Dual Tool Interface:** Each capability is exposed under a canonical name
  with a fully compatible legacy alias.
- **Hermetic Suite Environment:** The audited suite runs with its own `HOME`,
  `XDG_*` and `TMPDIR` per execution, so host mounts and host app paths cannot
  make a clean suite fail.

---

## 🔒 Hermetic Execution Environment

Every test execution creates a private `0700` sandbox under the run's temporary
directory and points `HOME`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`,
`XDG_STATE_HOME`, `XDG_RUNTIME_DIR` and `TMPDIR` to it. The audited suite never
inherits the host's `HOME`, `XDG_*`, `DREAMS_*`, `OPENCODE_*`/`OPENBOT_*` or
working-directory paths — a read-only host mount inside a sandbox cannot fail an
otherwise clean suite. The run root is removed when the execution ends;
`JEV_KEEP_HERMETIC=1` preserves it for investigation.

`XDG_CACHE_HOME` is the only shared directory: it points to
`<guard state>/hermetic-cache`, a persistent `0700` cache of compiled
tree-sitter grammars (tool infrastructure, not user data). It is anchored at the
guard's default state base, not at the per-run `JEV_STATE_DIR` override, so the
cache stays warm across isolated executions. `JEV_HERMETIC_CACHE_DIR` can pin
another absolute path.

The `rg` binary is resolved by the repository's own `find_rg_binary()` before
isolation and injected as `JEV_RG_BINARY` (its directory also joins `PATH` for
older resolvers). `PATH`, `LANG`/`LC_*`, `CI`, `NO_COLOR`/`TERM` and the guard's
own `JEV_*`/`CIRURGIC_*` configuration are preserved. If the sandbox cannot be
created, the run is reported `INCONCLUSIVE` with the explicit reason — never
approved. Suites that legitimately need other host tools under `$HOME` must
expose them on `PATH`. The effective paths are returned as `effective_env` in
the runner output for environment-vs-code triage.

---

## 🏛️ Verification Pipeline Architecture

`agent_quality_guard` runs a fail-fast, hierarchical verification pipeline:

```text
┌────────────────────────────────────────────────────────────────────────┐
│                   AGENT QUALITY GUARD PIPELINE                         │
├────────────────────────────────────────────────────────────────────────┤
│ 1. Layer 0 (`layer0_tests`): Real Deterministic Test Suites            │
│    • Python (`pytest` in isolated sequential chunks)                   │
│    • Node.js / TypeScript / Bun (`node --test`, `bun test`, `vitest`,  │
│      `jest`, plus package-level discovery for root-guarded monorepos)  │
│    • React Native / Expo (`jest`), Flutter / Dart (`flutter test`)     │
│    • Rust (`cargo test`), Go (`go test ./...`), C# (`dotnet test`)     │
├────────────────────────────────────────────────────────────────────────┤
│ 2. Layer 1 (`layer1_ast_guard`): NeedleASTGuard — Anti-Mock & Security │
│    • PROD_MOCK: unittest.mock / jest.mock in production src             │
│    • HARDCODED_SECRETS: high-entropy tokens, API keys, private keys    │
│    • SQL_INJECTION / DANGEROUS_EVAL / COMMAND_INJECTION                 │
├────────────────────────────────────────────────────────────────────────┤
│ 3. Layer 2 (`layer2_screener`): NeedleDefectScreener — Hygiene         │
│    • Structural telemetry on typing, swallowed exceptions & resources  │
├────────────────────────────────────────────────────────────────────────┤
│ 4. Layer 3 (`layer3_native_toolchain`): Native Compiler & Linter Bridge│
│    • TypeScript / JavaScript: `tsc --noEmit`, `eslint`, `biome`        │
│    • Python: `ruff check`, `mypy --no-incremental`                     │
│    • Rust / Go / Dart: `cargo clippy`, `go vet`, `flutter analyze`     │
│    • 600-second timeout budget; missing binaries report explicit skip  │
├────────────────────────────────────────────────────────────────────────┤
│ 5. Layer 4 (`layer4_tree_sitter`): Universal Tree-Sitter Meta-Rules    │
│    • FLOATING_PROMISES: orphan unawaited promises in async code         │
│    • SILENT_CATCH: empty except/catch blocks without telemetry          │
│    • Resource leaks, dangerous eval, command injection                  │
├────────────────────────────────────────────────────────────────────────┤
│ 6. Resilience Circuit Breaker                                          │
│    • State tracked across attempts (1 to 5)                            │
│    • Attempt 5: Triggers deterministic EMERGENCY_RELEASE               │
└────────────────────────────────────────────────────────────────────────┘
```

Any blocking violation short-circuits the remaining layers (`fail-fast`), and
every skipped or unexecuted layer is explicitly recorded in `layers_skipped`
and `skip_reasons` rather than masked as zero violations.

---

## 🛠️ MCP Tools Reference

The server runs over standard `stdio` and registers four tool names serving
two underlying deterministic implementations:

| Canonical tool          | Legacy alias (deprecated)  | Purpose                              |
| ----------------------- | -------------------------- | ------------------------------------ |
| `cirurgic_search`       | `qmd_search`               | Hybrid AST + Ripgrep + RRF search    |
| `agent_quality_guard`   | `needle_verify_delivery`   | Deterministic delivery verification  |

### 1. `cirurgic_search` (canonical search)

Hybrid code search combining exact lexical matching (**Ripgrep**) with
semantic/AST extraction (**Needle 3 / Tree-Sitter**) and **Reciprocal Rank
Fusion (RRF)** ranking — all on CPU, with no ML dependency. Use it to explore
code, locate functions, understand business rules and investigate bugs while
keeping the LLM context window under control.

**Parameters:**

- `query` *(string, required)*: Technical or semantic question about what to
  locate in the code.
- `workspace` *(string, optional)*: Path to the repository/workspace to search
  (defaults to the current working directory).
- `scope` *(string, optional)*: Comma-separated list of directories, modules
  or paths to restrict the search to.
- `exclude_patterns` *(string[] | string, optional)*: Additional gitignore-style
  globs to exclude for this call only, using the same semantics as
  `.cirurgicignore`. A single string is also accepted. The exclusions are
  **additive** — they are summed with the universal builtins and the workspace
  `.cirurgicignore`, never overriding them. Applied identically on the lexical
  (ripgrep/grep) and AST legs of the hybrid engine.
- `max_tokens` *(integer, optional)*: Hard cap on the token budget of the
  returned context (default `1200`). Protects the caller's context window.
- `depth` *(integer, optional)*: Maximum search depth — the number of
  directory-tree levels walked (ripgrep `--max-depth` / walk cutoff) and,
  when applicable, the AST relational depth (`Needle3Query.relational_depth`,
  valid range 0–5). **Default `None` = unlimited depth**, identical to the
  historical behavior for callers that omit the parameter. MCP clients that
  already send an explicit `depth` remain 100% backward compatible.

**Output:** a ranked list of snippets. Each entry carries `file`, `lines`,
`rrf_score`, `relations` (AST links), `exact_matches`, `content`, `source`
(`hybrid` / `needle_semantic` / `grep_literal`) and an estimated `tokens`
count.

### 2. `qmd_search` (legacy alias — deprecated)

A 100% compatible alias routing to the **exact same implementation and
signature** as `cirurgic_search`, kept for clients and cached agent prompts
that still call the old name. **New integrations should use
`cirurgic_search`.** The alias will be maintained for backward compatibility
indefinitely, but no new behavior will be added to it.

### 3. `agent_quality_guard` (canonical verification)

The primary tool to audit and validate a delivery before closing an issue or
card. Runs the full pipeline above.

**Parameters:**

- `workspace` *(string, optional)*: Absolute path to the repository/workspace
  being audited (defaults to the current working directory).
- `audit_mode` *(string, optional)*: `"delta"` (only staged/modified files) or
  `"full"` (entire repository). Defaults to `"delta"`.
- `attempt_number` *(integer, optional)*: Current cycle attempt (1–5). The
  authoritative circuit-breaker count is tracked server-side; this value is
  informational.
- `pedido` *(string, optional)*: Description of the requested delivery, for
  the audit log.
- `resultado` *(string, optional)*: Summary of the implemented changes, for
  the audit log.
- `task_type` *(string, optional)*: Classification tag (default
  `"codigo_producao"`).

**Output schema:**

```json
{
  "passed": true,
  "status": "APPROVED",
  "verdict_state": "VERIFIED_PASS",
  "evidence_executed": true,
  "attempt_number": 1,
  "pytest_success": true,
  "pytest_chunks": [
    {
      "chunk_id": "chunk_multistack_node_ts_bun",
      "passed": true,
      "total_passed": 12,
      "total_failed": 0,
      "execution_time_seconds": 1.42,
      "failure_details": []
    }
  ],
  "layers_executed": [
    "layer0_tests",
    "layer3_native_toolchain",
    "layer4_tree_sitter"
  ],
  "layers_skipped": [
    "layer1_ast_guard",
    "layer2_screener"
  ],
  "skip_reasons": {
    "layer1_ast_guard": "AST Guard Python não aplicável à stack JS (varredura semântica JS executada na Camada 3)",
    "layer2_screener": "Screener Python não aplicável à stack JS"
  },
  "layer_status": {
    "layer0_tests": "executed",
    "layer1_ast_guard": "not_applicable",
    "layer2_screener": "not_applicable",
    "layer3_native_toolchain": "executed",
    "layer4_tree_sitter": "executed"
  },
  "inconclusive_reasons": [],
  "blocking_ast_violations": [],
  "structural_ast_warnings": [],
  "layer1_toolchain_diagnostics": [],
  "toolchain_status": [
    { "name": "tsc", "available": true, "skipped": false, "reason": null, "duration_ms": 840.2 },
    { "name": "js_linter", "available": true, "skipped": false, "reason": null, "duration_ms": 310.5 }
  ],
  "layer2_meta_rule_violations": [],
  "tool_name": "agent_quality_guard"
}
```

- **Statuses (`status`):** `APPROVED`, `REJECTED`, or `EMERGENCY_RELEASE`.
- **Verdict states (`verdict_state`):**
  - `VERIFIED_PASS` — real test suite and applicable static/AST layers executed and passed (`passed: true`, `evidence_executed: true`).
  - `VERIFIED_FAIL` — deterministic failure in tests, AST guard, native toolchain, or Tree-Sitter meta-rules (`passed: false`).
  - `INCONCLUSIVE` — required test runner or native toolchain binary is missing, timed out, or produced no verifiable execution evidence (`passed: false`, `evidence_executed: false`).
  - `NOT_APPLICABLE` — target layer does not apply to the detected stack.
  - `EMERGENCY_RELEASE` — fifth attempt reached without a clean pass; the terminal circuit emits a Technical Infeasibility Report (`passed: false`, `approved_with_caveat: false`) and **never approves** without executed evidence.

#### Stack/capability detection and interpreter resolution (TICKET-SGA-13)

Every payload also carries the detection evidence:

| Field | Meaning |
|---|---|
| `detected_stacks` | All capabilities found at the root and in subdirectories up to depth 2, ordered by a stable precedence. |
| `detected_projects` | Relative subdirectory roots that own a canonical manifest (e.g. `receptor-linux`). |
| `detection_probed_manifests` | Canonical manifests actually probed. |
| `detection_scanned_dirs` | Relative directories actually scanned. |
| `interpreter_used` / `interpreter_source` | The interpreter/command used for the Python suite and where it came from (`workspace_venv`, `project_venv`, `uv`, `poetry`, `pipenv`, `server_fallback`). |

- **Probed manifests:** `pyproject.toml`, `setup.py`, `setup.cfg`, `Pipfile`,
  `poetry.lock`, `requirements.txt`, `pytest.ini`, `tox.ini`, `package.json`,
  `tsconfig.json`, `Cargo.toml`, `go.mod`, `pubspec.yaml`, `build.gradle`,
  `build.gradle.kts`, `settings.gradle`, `settings.gradle.kts`, `gradlew`.
- **Python capability includes real pytest suites:** a repository whose only
  Python evidence is `tests/**/test_*.py` (or `tests/**/*_test.py`,
  `test_*.py`/`*_test.py`) is detected as `PYTHON_GENERIC` instead of `UNKNOWN`.
- **Gradle/Kotlin — analysis, never an executable test stack:** `ANDROID_GRADLE`
  is still declared in `detected_stacks` and never becomes the primary/executable
  test stack. Kotlin coverage runs in the native bridge (see below).
- **`INCONCLUSIVE` is not a merit rejection.** A verdict driven by structure
  (no mapped runner, empty workspace) or by the environment (a real module
  missing from the `server_fallback` interpreter) means the delivery could not
  be *proven*, not that it failed. When the resolved interpreter is
  `server_fallback` and the suite raises `ModuleNotFoundError`/`ImportError` for
  a real module, the verdict is `INCONCLUSIVE` with the module name, the
  interpreter used and how to fix it; if the project's own interpreter was
  resolved, the same import error is a real defect (`VERIFIED_FAIL`).
- **Official path for multi-stack repositories:** point the `workspace` argument
  at the subproject that owns its own test suite. A subproject without its own
  suite is reported as `INCONCLUSIVE` (never a merit rejection), and the
  `detected_projects`/`detection_scanned_dirs` fields tell you which roots were
  found.

#### Kotlin coverage (TICKET-SGA-14, Phase B)

Kotlin sources `.kt` are analyzed by the native bridge whenever the workspace
has Gradle manifests or Kotlin files, **regardless of the primary stack**
(a Python or JS/TS repository that also carries `.kt` still gets Kotlin
coverage):

| Field | Meaning |
|---|---|
| `kotlin_sources_count` | Real count of executable `.kt` sources (Gradle `.kts` scripts are recognized as manifests, not counted). |
| `kotlin_analyzed` | `true` only when an analyzer actually ran: `detekt` produced a valid XML report, **or** Tree-Sitter parsed a `.kt` file (grammar available). |
| `kotlin_runner_status` | Per-runner telemetry: `detekt`, `gradle_lint`, `tree_sitter` (`executed`/`skipped`/`error` + reason). Absence is declared, never faked. |

- **Runner order — `detekt` first:** `detekt --input <files>
  --build-upon-default-config --report xml:<tmp>` runs over the `.kt` sources.
  The XML report is written to a temporary directory, **never** into the target
  repository. `detekt` exits non-zero when it finds issues, so the exit code
  alone is not a failure: the bridge validates the XML report. A non-zero code
  **without** a valid report is a tool error (`status="error"` →
  `critical_failures` → `INCONCLUSIVE`);
  `severity=error` findings block (`VERIFIED_FAIL`), while
  `warning`/`info` stay as structural alerts.
- **Tree-Sitter second:** when the Kotlin grammar is loadable, Tree-Sitter
  analyzes `.kt` files (`languages_parsed`). A real parsed `.kt` counts as an
  executed analyzer. If the grammar is unavailable, `languages_skipped` carries
  `kotlin` with an explicit reason and Tree-Sitter does **not** claim
  "0 violations" coverage.
- **`gradlew lint` is opt-in only:** it writes build artifacts into the target
  repository, so it never runs by default. It executes **only** with
  `JEV_KOTLIN_GRADLE_LINT=1` **and** an Android SDK detected
  (`ANDROID_HOME`/`ANDROID_SDK_ROOT`); otherwise it is reported as `skipped`
  with the reason. No test executes Gradle for real.
- **Hard invariant:** Kotlin detected (`kotlin_sources_count > 0`) with
  `kotlin_analyzed == false` always produces an actionable `inconclusive_reasons`
  entry (install `detekt`/`detekt-cli` or enable the Kotlin grammar) and the
  verdict can be at most `INCONCLUSIVE` — **never** `VERIFIED_PASS`. Across all
  branches (Python, JS/TS, non-JS) this rule is symmetric.
- **Installing `detekt` is the environment's responsibility, not the gate's.**
  The gate never installs toolchains over the network during homologation. If
  `detekt` is absent, the absence is reported honestly instead of silently
  inflating coverage.

### 4. `needle_verify_delivery` (legacy alias — deprecated)

A fully compatible alias routing to the **exact same implementation and
signature** as `agent_quality_guard`. Kept for older clients and cached
system prompts. **New integrations should call `agent_quality_guard`
directly.**

---

## 🔍 Configurable Exclusions

Both tools honor layered exclusion rules so that credentials, vendored code
and generated artifacts never leak into search results or audit reports.

### `.cirurgicignore` (workspace-level)

Place a `.cirurgicignore` file at the **root of the workspace** (e.g.
`<repo>/.cirurgicignore`). The file is loaded only if it exists. Syntax is a
subset of gitignore: one pattern per line, `#` starts a full-line comment,
blank lines are ignored, and a trailing `\r` is tolerated (CRLF-safe).

```gitignore
# .cirurgicignore — keep secrets and vendored code out of every scan
.env
*.pem
*.key
node_modules/
vendor/
dist/
build/
*.min.js
screenshots
panel/*.js
legacy/
```

**Pattern semantics:**

| Pattern form        | Meaning                                                        |
| ------------------- | -------------------------------------------------------------- |
| Bare name (no `/`)  | e.g. `screenshots` or `.agent-teams` — matches at **any** level, as a file **or** a directory. |
| Contains `/`        | e.g. `panel/*.js` — anchored to the **workspace root**.        |
| Trailing `/`        | e.g. `legacy/` — directory-only match.                         |
| Leading `!`         | **Not supported.** A line starting with `!` is ignored entirely (no negation). |

The file is re-read on every call, so edits take effect immediately without
restarting the MCP server. Its patterns are **summed** with the universal
builtins and any per-call `exclude_patterns` — they never remove or override
those.

### Global ignore (user-level)

A single ignore file can apply to **every** workspace, so each repository no
longer needs its own `.cirurgicignore` for purely personal rules (caches,
scratch dirs, secrets stored outside the repo). The path is resolved on every
merge, never at import time:

1. `CIRURGIC_GLOBAL_IGNORE` — absolute path, when set (non-empty);
2. `$XDG_CONFIG_HOME/search-guard/ignore` — when `XDG_CONFIG_HOME` is set;
3. `~/.config/search-guard/ignore` — the default.

The file is read only if it exists; syntax and pattern semantics are the same
as `.cirurgicignore` (negation `!` is not supported). An absent, unreadable,
empty or comment-only file is an empty layer — never an error and never
over-exclusion.

- **On by default** when the file exists. This is deliberate: requiring an
  environment variable per service would recreate the per-repository
  configuration this layer removes.
- **Emergency off switch:** set `CIRURGIC_USE_GLOBAL_IGNORE=0` (also
  `false`, `off`, `no`). The variable is read on every merge.
- **Additive:** patterns are summed with the builtins, `.cirurgicignore` and
  per-call `exclude_patterns`; they never remove or override those.
- **Hermetic environments:** the default path follows the `HOME`/`XDG`
  in effect, so under a hermetic `HOME` the file is simply not found and the
  layer is absent. Only an explicit `CIRURGIC_GLOBAL_IGNORE` crosses into a
  hermetic child — the host user's real config is never injected.
- This layer is separate from `.gitignore` (below): no git listing and no
  subprocess are involved.

Layer precedence (additive, later layers only add exclusions):
`builtins` → `workspace_ignore` (`.cirurgicignore`) → `global_ignore` →
`explicit_patterns` → `gitignore`.

### `.gitignore` (workspace-level, AST route)

When the workspace is a real git worktree, the AST route also honors the
repository's `.gitignore` files — root and nested — exactly as git does:
negation (`!`), root anchoring (`/name`), `**`, and per-directory files. The
layer is **on by default** for parity with the lexical route (ripgrep already
honors `.gitignore` natively) and mirrors git's rule that a file cannot be
re-included while its parent directory is excluded.

The semantic is delegated to the system `git` binary with a single batch
listing (`git ls-files --others --ignored --exclude-per-directory=.gitignore
--directory`), so no new dependency is required. Only `.gitignore` is read:
`.git/info/exclude` and the global excludes file are out of scope.

- **Emergency off switch:** set `CIRURGIC_USE_GITIGNORE=0` (also accepts
  `false`, `off`, `no`). The variable is read on every call.
- **Additive:** the layer never removes the builtin safe defaults, the
  `.cirurgicignore` patterns, or per-call `exclude_patterns`.
- **Escape hatch:** an explicit `scope` pointing inside a git-ignored subtree
  pierces **only** this layer; builtins and `.cirurgicignore` still apply.
- **Safe fallback:** if git is unavailable, the workspace is not a git
  worktree, or the listing fails/times out, the layer is skipped rather than
  over-excluding.

### Time budget and cancellation (hybrid route)

The hybrid search can be called with a per-request time budget. The wrapper
computes the remaining real budget and passes it to the AST route as
`timeout_s`, an additive and optional field on the internal query contract;
when no budget is supplied the field is omitted and behavior is identical to
before.

- **One cause per response:** when the AST engine cuts its walk on the budget
  it reports `walk_deadline`, and the wrapper replaces `global_timeout` with
  it in the same cut instead of reporting two independent causes.
- **Per-request engine:** each call builds its own AST engine. A walk thread
  that outlives a canceled await keeps its diagnostics to itself, so a
  canceled search cannot contaminate the next one.
- **Known limitation:** with a very short budget the wrapper's `wait_for` can
  fire before the engine signals its own cut. In that case the response is
  reported as `global_timeout` with zero snippets; partial results are only
  preserved when the engine reaches its deadline first. This is expected
  behavior, not a defect: the `wait_for` and task cancellation remain the
  last line of defense.

### `exclude_patterns` (per-call, search tools only)

Pass extra globs for a single invocation without touching the file. This
parameter is available on the **search tools** (`cirurgic_search` and its
legacy alias `qmd_search` — same signature); it is not a parameter of
`agent_quality_guard`, which is not a search tool.

```json
{
  "tool": "cirurgic_search",
  "args": {
    "query": "payment retry logic",
    "exclude_patterns": ["**/fixtures/**", "**/*.snapshot.ts"]
  }
}
```

Patterns from `exclude_patterns` are **additive**: they are summed with the
universal builtins and `.cirurgicignore`, never overriding them. The engine
applies them identically on both legs of the hybrid search — the lexical
route (ripgrep/grep) and the AST route (`_find_candidate_files`).

### Builtin safe defaults

Even without configuration, the engine always skips a universal set of noise
directories: `.git`, `node_modules`, `dist`, `__pycache__`, `.venv`,
`pytest_cache`, and `.mypy_cache`.

---

## 📊 Token-Budget Estimation (`CHARS_PER_TOKEN = 3.8`)

Context returned by `cirurgic_search` is bounded by `max_tokens` (default
`1200`). To enforce that bound without loading a real tokenizer, the engine
uses a **fast heuristic**:

```text
estimated_tokens = ceil(len(text) / CHARS_PER_TOKEN)     where CHARS_PER_TOKEN = 3.8
```

`CHARS_PER_TOKEN` is a **named constant** defined once in
`agent_quality_guard/core/schemas.py` (single source of truth) and imported
by the search and needle engines in place of any inline magic number.

**This is a high-fidelity heuristic approximation for fast budget calculation
of snippets — it is not a strict cryptographic guarantee of token count.**
It is calibrated on the empirical ratio for mixed code/natural-language
snippets (≈ 3.8 characters per token for English prose and common programming
syntax) and is deliberately chosen because:

- it costs **zero milliseconds** and zero dependencies — no BPE table is
  loaded;
- it is **deterministic** — the same input always yields the same budget;
- it is **conservative enough** — the `ceil()` and a floor of 1 ensure we
  never under-count so badly that a single snippet blows the caller's window.

Treat the reported `tokens` as a **budget-control approximation** for keeping
LLM context windows in check, not as a billing-exact or model-exact token
count. Different tokenizers (Claude, GPT, Gemini, Llama) will disagree with
this figure by a few percent in either direction — which is acceptable for
its purpose: truncating *before* the context overflows.

---

## 🚀 Installation & Usage

### Running Locally with Python

```bash
# Clone the repository
git clone https://github.com/maiteuxzanela/search-guard-agent.git
cd search-guard-agent

# Create a virtual environment and install dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Run the MCP server via stdio
agent-quality-guard-mcp
```

### Configuring in OpenCode / OpenChamber (`opencode.json`)

```json
{
  "mcp": {
    "search-guard-agent": {
      "type": "stdio",
      "command": "/path/to/search-guard-agent/.venv/bin/python",
      "args": ["/path/to/search-guard-agent/agent_quality_guard/mcp_server.py"],
      "env": { "PYTHONPATH": "/path/to/search-guard-agent" }
    }
  }
}
```

### Configuring in Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "search-guard-agent": {
      "command": "/path/to/search-guard-agent/.venv/bin/python",
      "args": ["/path/to/search-guard-agent/agent_quality_guard/mcp_server.py"]
    }
  }
}
```

---

## 📦 Migration from Legacy Packages

The former standalone projects **`cirurgic-search-mcp`** and
**`agent-quality-guard`** have been unified into this single package. Summary
of what changed:

| Before                                             | After                                          |
| -------------------------------------------------- | ---------------------------------------------- |
| `npx -y cirurgic-search-mcp`                       | `npx -y search-guard-agent`                    |
| `npx -y agent-quality-guard`                       | `npx -y search-guard-agent`                    |
| Tool `qmd_search`                                  | Tool `cirurgic_search` (alias kept)            |
| Tool `needle_verify_delivery`                      | Tool `agent_quality_guard` (alias kept)        |
| Python package `agent-quality-guard-mcp`           | Python package `search-guard-agent`            |

**What you need to do:**

1. **NPM users of `cirurgic-search-mcp`:** switch your `npx`/`package.json`
   reference to `search-guard-agent`. The old package is deprecated and will
   not receive new features.
2. **NPM users of `agent-quality-guard`:** switch to `search-guard-agent`.
   The `agent-quality-guard` bin alias is still shipped for backward
   compatibility, so existing local scripts keep working.
3. **Callers of `qmd_search`:** rename to `cirurgic_search` when convenient.
   The alias continues to work with an identical signature; it is soft-deprecated
   and only maintained for backward compatibility.
4. **Callers of `needle_verify_delivery`:** rename to `agent_quality_guard`
   when convenient. Same compatibility guarantee.

> **CLI alias note:** the historical underscore bin alias `agent_quality_guard`
> was retired in this unification. Use the canonical `search-guard-agent`
> command or the hyphenated `agent-quality-guard` alias — both still map to the
> same `bin/agent-quality-guard.js` entry point.

See [`CHANGELOG.md`](./CHANGELOG.md) for the full history.

---

## 🧪 Testing

search-guard-agent enforces rigorous anti-mock testing on itself:

```bash
# Run the complete deterministic test suite
pytest tests/ -v

# Lint and type-check (what the quality gate runs)
ruff check agent_quality_guard/ tests/
mypy --no-incremental agent_quality_guard/
```

Contributions must include real tests against real dependencies — no mocks in
production code. See [`CONTRIBUTING.md`](./CONTRIBUTING.md).

---

## 🔐 Security

To report a vulnerability, please follow the responsible-disclosure process in
[`SECURITY.md`](./SECURITY.md). Do not open a public issue for security
reports.

---

## 📄 License

MIT License. See [LICENSE](./LICENSE) for details.
