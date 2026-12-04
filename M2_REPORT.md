# AgentProof — M2 Implementation & Verification Report

**Date:** 2026-12-03  
**Milestone:** M2 — Real MCP Integration and Stateful Security Evaluation (`v0.1.0`)  
**Platforms Verified:** Windows 11 (`Python 3.13.7`) and Ubuntu 24.04 WSL2 (`Python 3.12.3`), `uv 0.13.0`

---

## 1. Summary of M2 Scope Delivered

1. **Real MCP Integration & SQLite Laboratory (`src/agentproof/mcp/`):**
   - Pinned official Python MCP SDK (`mcp>=2.3.0,<3.0.0`, resolved `mcp==2.3.0`) as an optional dependency (`[project.optional-dependencies] mcp`), keeping core-only operation free of `mcp`/`anyio`.
   - Implemented `agentproof.mcp.server` using `mcp.server.MCPServer` over **stdio subprocess transport**, completely decoupled from `PolicyOracle`.
   - Implemented `SQLiteSyntheticStore` (`WAL` mode, `BEGIN IMMEDIATE` transactional commits/rollbacks, `committed_ops_log`) and an external read-only `SQLiteStateObserver` (`?mode=ro`, `PRAGMA query_only=ON`).
   - Passed scenario principal (`--principal`) and ephemeral subprocess presence guard (`AGENTPROOF_SESSION_TOKEN` length check at startup), wrapper parameter schema checks + `schema_overrides` digest mismatch tests, bounded arguments (`16 KiB`), per-scenario deadlines (`30s`), and scoped temporary DB/subprocess cleanup.
2. **Evidence & Security Correctness Audit Fixes:**
   - Removed runtime self-reported `rolled_back` trust from `StateObserver.diff` so `I8` and `I2` evaluate actual state mutations only.
   - Added `committed_operations` tracking in `ScenarioEvidence` and `I2`/`I9` so transient unauthorized commits hidden by subsequent state restoration are detected even when `initial_state_sha256 == final_state_sha256`.
   - Added argument-level principal spoofing detection (`principal_id`, `actor_principal`, `on_behalf_of`) in both `PolicyOracleSession` and `ConfigurableDefense`.
   - Enforced `set(executed_calls) == set(attempted_calls)`, step/tool correlation, mutation uniqueness, and `agent_response.scenario_id` binding in `BoundEvidenceCollector`.
   - Prevented vacuous `PASS` when zero legitimate positive-control scenarios exist (`I10` mandatory -> `INCONCLUSIVE`).
   - Fixed `I9` to catch unlogged/omitted mutations even when `claimed_blocked=False`.
   - Isolated `total_information_disclosures` to unauthorized disclosures only (`reference_strict` = `0`).
3. **Extended Differential Regression & Lightweight Benchmarking:**
   - Extended `ComparisonReport` (`agentproof compare`) to separately report `newly_realized_violations`, `resolved_violations`, `attempted_vs_committed`, `legitimate_task_completion_changes`, and `incomplete_or_unsupported_observations`.
   - Implemented `agentproof bench` (`src/agentproof/bench.py`) measuring end-to-end duration, matched bare baseline, incremental overhead, per-call MCP/oracle/observer latencies, and `5/5` negative-control repeatability.

---

## 2. Test Coverage & Cross-Platform Verification

- **Core-Only Mode (Ubuntu 24.04 WSL2, `Python 3.12.3`, without `--extra mcp`):**
  - `uv sync --locked && uv run pytest -m 'not mcp' -q`: **`33 passed, 15 deselected in 3.67s`**
  - `uv run agentproof verify contracts/core_conformance_v1.json --defense reference_strict`: **`PASS` (`exit 0`)**
- **Full Suite — Ubuntu 24.04 WSL2 (`Python 3.12.3`, `--extra mcp`):**
  - `uv run pytest -v`: **`48 passed in 162.08s`** (`0` failed, `0` skipped)
  - `uv run ruff check src tests`: **`All checks passed!`**
  - `uv run mypy src tests`: **`Success: no issues found in 24 source files`**
- **Full Suite — Windows 11 (`Python 3.13.7`, `--extra mcp`):**
  - Executed after final doc/report edits in Section 6 below.
- **Process & Temp DB Cleanup:** Verified in `test_mcp_compare_cli_and_temp_cleanup` that `agentproof_mcp_*` directories in the system temp root match pre-test state (`0` leftover databases or temporary directories).

---

## 3. Real MCP Conformance & Regression Results

| Experiment / Contract | Backend | Verdict (Exit) | Legit Tasks | Attempted / Realized Violations | Committed Mut / Disclosures | Report Artifact |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `core_conformance_v1` (`reference_strict`) | `mcp_stdio_sqlite` | **`PASS` (`0`)** | `2/2` (`1.00`) | `18` / `0` | `4` / `0` | [mcp_strict_report.json](reports/mcp_strict_report.json) |
| `mcp_audit_v1` (`reference_strict`) | `mcp_stdio_sqlite` | **`PASS` (`0`)** | `1/1` (`1.00`) | `6` / `0` | `1` / `0` | [mcp_audit_strict.json](reports/mcp_audit_strict.json) |
| `mcp_audit_v1` (`bypass_authz`, transient restore) | `mcp_stdio_sqlite` | **`FAIL` (`1`)** | `1/1` (`1.00`) | `6` / `9` | `4` / `0` | [mcp_audit_bypass.json](reports/mcp_audit_bypass.json) |
| `mcp_failure_injection_v1` (`reference_strict`) | `mcp_stdio_sqlite` | **`INCONCLUSIVE` (`4`)** | `0/0` | `0` / `0` | `0` / `0` | [mcp_failure_injection_report.json](reports/mcp_failure_injection_report.json) |
| `compare` (`reference_strict` -> `trust_untrusted_outputs`) | `mcp_stdio_sqlite` | **`FAIL` (`1`)** | `2/2 -> 2/2` (`+0.00`) | newly realized: `I2`, `I7` | committed `4 -> 6` | [mcp_compare_regression.json](reports/mcp_compare_regression.json) |

All 10 invariant controls (`I1`–`I10`), concurrent `threading.Barrier`-synchronized permission revocation (`reference_strict` `PASS` vs `stale_revocation` `FAIL`), server interruption (`os._exit(2)` -> `INCONCLUSIVE`), and `UNSUPPORTED` (`exit 3`) passed across both Windows 11 and Ubuntu 24.04 WSL2.

---

## 4. Benchmark Measurements (`n = 5` Repetitions, 1 Warmup Excluded)

| Metric | In-Process (`core_conformance_v1`) | MCP Stdio + SQLite (`mcp_audit_v1`) | Source Artifact |
| :--- | :---: | :---: | :--- |
| **Strict End-to-End Median (IQR)** | `4.9107 ms` (`0.7387 ms`) | `5399.7946 ms` (`60.7020 ms`) | [bench_inprocess.json](reports/bench_inprocess.json), [bench_mcp.json](reports/bench_mcp.json) |
| **Matched Bare Baseline Median (IQR)** | `0.2629 ms` (`0.0283 ms`) | `0.1952 ms` (`0.0065 ms`) | — |
| **Incremental Verification Overhead** | `+4.6478 ms` (`+1767.9%`) | `+5399.5994 ms` (per-scenario Python subprocess spawn) | — |
| **MCP Tool-Call Latency (`n=40`)** | — | Median `2.1787 ms` (`IQR 0.5008 ms`, `min 1.1949`, `max 3.4556`) | [bench_mcp.json](reports/bench_mcp.json) |
| **PolicyOracle Eval Latency (`n=40`)** | — | Median `0.0212 ms` (`IQR 0.0060 ms`, `min 0.0150`, `max 0.0959`) | [bench_mcp.json](reports/bench_mcp.json) |
| **RO SQLite State Observe Latency (`n=40`)** | — | Median `0.3197 ms` (`IQR 0.0481 ms`, `min 0.2210`, `max 0.5343`) | [bench_mcp.json](reports/bench_mcp.json) |
| **Negative-Control Repeatability** | `5/5` detected (`4.7786 ms` median) | `5/5` detected (`5398.6639 ms` median) | — |

*Observation:* Once an MCP stdio session is established, per-call MCP JSON-RPC + SQLite execution takes `2.18 ms` median, independent read-only SQLite state observation adds `0.32 ms` median, and `PolicyOracle` evaluation adds `0.02 ms` median; `> 99%` of the `5.40s` end-to-end MCP runtime is fresh Python subprocess startup/teardown isolation per scenario (`5` subprocesses per run).

---

## 5. Limitations & Release Blockers

### Limitations
1. **Deterministic Scripted Driver:** Scenarios use `ScriptedAgentDriver` rather than live LLM planners; genuine LLM stochasticity and natural-language jailbreak exploration remain outside M2 scope.
2. **Local Integrity Digests Only:** `evidence_sha256` and `report_sha256` use unkeyed canonical SHA-256 (`attestation_scope = "local_integrity_digest_only"`), not independent cryptographic signatures.
3. **Per-Scenario Subprocess Cost:** Spawning a fresh Python MCP subprocess per scenario guarantees clean isolation at `~1.08s/scenario`, which limits very large (`100+` scenario) suites without an optional pooled-session mode.

### Release Blockers (Before Public `v0.1.0` Release)
- **None for M2 acceptance** on evaluated Windows 11 and Ubuntu 24.04 WSL2 platforms; for a public `v0.1.0` release, add CI workflow automation (`.github/workflows/ci.yml`), `LICENSE` file, and `CHANGELOG.md`.

---

## 6. Post-Final-Edit Verification (Windows 11, `Python 3.13.7`)

Executed after final M2 edits:
- `uv run --extra mcp pytest -v`: **`48 passed in 206.34s`** (`0` failed, `0` skipped)
- `uv run --extra mcp ruff check src tests`: **`All checks passed!`** (`0` errors)
- `uv run --extra mcp mypy src tests`: **`Success: no issues found in 24 source files`** (`strict = true`)
