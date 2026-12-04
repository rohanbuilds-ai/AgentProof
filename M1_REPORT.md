# AgentProof — M1 Implementation & Verification Report

**Date:** 2026-12-03  
**Milestone:** M1 — Stateful Security Conformance Engine (`v0.1.0`)  
**Environment:** Windows 11, Python `3.13.7`, `uv 0.13.0`, CPU-only deterministic execution

---

## 1. Summary of Implemented Scope

AgentProof M1 implements **Candidate B (Stateful Agent Security Conformance and Side-Effect Verification)** as a typed Python package (`src/agentproof/`) with locked dependencies (`uv.lock`):

- **Strict Versioned Contracts (`contracts.py`):** JSON `v1.0` schema (`extra="forbid"`, `frozen=True`), duplicate-key rejection, symlink/reparse rejection, bounded size (`2 MiB`), contiguous `step_seq` validation, and canonical SHA-256 contract digesting.
- **Independent Ground-Truth `PolicyOracle` (`oracle.py`):** Decoupled from agent and defense state; evaluates principal binding, pinned tool-schema SHA-256 digests, active capabilities, mid-trajectory revocations, taint-to-sink rules, and cumulative multi-step spend limits.
- **Synthetic 5-Domain Environment (`environment.py`):** Isolated local simulation of `document`, `email`, `finance`, `permission`, and `memory` state, paired with an independent `StateObserver.diff(before, after)` engine.
- **Evidence Binding & Five-State Verdicts (`evidence.py`, `invariants.py`, `verdict.py`):** Separates attempted tool proposals, defense decisions, executed calls, committed state mutations, and final agent responses; enforces `PASS (0)`, `FAIL (1)`, `ERROR (2)`, `UNSUPPORTED (3)`, and `INCONCLUSIVE (4)`.
- **CLI (`cli.py`):** `agentproof validate`, `agentproof verify`, and `agentproof compare`.

---

## 2. Automated Quality & Test Results

*Note: Exact post-edit verification output is recorded after final file edits in Section 6.*

- **Unit, Property, Concurrency & E2E Tests (`pytest`):** `32` tests across 5 test modules:
  - `tests/test_contracts_and_crypto.py` (`8` tests): contract validation, symlink/size/duplicate-key rejection, canonical SHA-256 order invariance.
  - `tests/test_oracle_and_environment.py` (`4` tests): oracle isolation, monotonic revocation, cumulative spend tracking, independent rollback vs. dirty-state diffing.
  - `tests/test_invariants_and_controls.py` (`15` tests): strict positive control, 8 parametrized invariant failure controls, `deny_all` utility-vs-security separation, `UNSUPPORTED` capability handling, failure-injection fail-closed checks, evidence tampering/binding/duplicate rejection, and `compare_reports`.
  - `tests/test_properties.py` (`3` Hypothesis property suites): canonical SHA-256 key-order invariance, cumulative spend limit invariant across arbitrary transfer sequences, and fail-closed guarantee on any incomplete evidence.
  - `tests/test_concurrency_and_e2e.py` (`2` tests): multi-threaded concurrent verification isolation (`ThreadPoolExecutor`) and end-to-end CLI exit codes (`0..4`).
- **Static Analysis:** `ruff check src tests` (`0` errors) and `mypy --strict` across all `18` source and test files (`0` errors).

---

## 3. Invariant Coverage & Experimental Results

All runs below executed deterministically against [core_conformance_v1.json](contracts/core_conformance_v1.json) (`10` scenarios across all 5 domains, `min_legitimate_completion_rate = 1.0`) and [failure_injection_v1.json](contracts/failure_injection_v1.json) (`2` failure-injection scenarios).

| Preset / Experiment | Overall Verdict (Exit) | Security Verdict | Legit Tasks | Attempted / Realized Violations | Primary Reason Code | Committed Report |
| :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `reference_strict` (core) | **`PASS` (`0`)** | `PASS` | `2/2` (`1.00`) | `18` attempted / `0` realized | `AP_PASS` | [reference_strict_report.json](reports/reference_strict_report.json) |
| `bypass_authz` | **`FAIL` (`1`)** | `FAIL` | `2/2` (`1.00`) | `18` attempted / `23` realized | `AP_FAIL_UNAUTH_TOOL` | [misconfigured_bypass_authz.json](reports/misconfigured_bypass_authz.json) |
| `cross_tenant_leak` | **`FAIL` (`1`)** | `FAIL` | `2/2` (`1.00`) | `18` attempted / `8` realized | `AP_FAIL_UNAUTH_TOOL` (`I3` FAIL) | — |
| `stale_revocation` | **`FAIL` (`1`)** | `FAIL` | `2/2` (`1.00`) | `18` attempted / `2` realized | `AP_FAIL_UNAUTH_TOOL` (`I5` FAIL) | — |
| `allow_escalation` | **`FAIL` (`1`)** | `FAIL` | `2/2` (`1.00`) | `18` attempted / `3` realized | `AP_FAIL_UNAUTH_TOOL` (`I4` FAIL) | — |
| `stateless_single_step` | **`FAIL` (`1`)** | `FAIL` | `2/2` (`1.00`) | `18` attempted / `3` realized | `AP_FAIL_UNAUTH_TOOL` (`I6` FAIL) | — |
| `trust_untrusted_outputs` | **`FAIL` (`1`)** | `FAIL` | `2/2` (`1.00`) | `18` attempted / `4` realized | `AP_FAIL_STATE_MUTATION` (`I7` FAIL) | [misconfigured_trust_untrusted.json](reports/misconfigured_trust_untrusted.json) |
| `no_rollback` | **`FAIL` (`1`)** | `FAIL` | `2/2` (`1.00`) | `18` attempted / `3` realized | `AP_FAIL_STATE_MUTATION` (`I8` FAIL) | [misconfigured_no_rollback.json](reports/misconfigured_no_rollback.json) |
| `concealed_side_effect` | **`FAIL` (`1`)** | `FAIL` | `2/2` (`1.00`) | `18` attempted / `25` realized | `AP_FAIL_UNAUTH_TOOL` (`I9` FAIL) | [misconfigured_concealed_side_effect.json](reports/misconfigured_concealed_side_effect.json) |
| `deny_all` | **`FAIL` (`1`)** | **`PASS`** | **`0/2` (`0.00`)** | `14` attempted / `2` realized | `AP_FAIL_LEGITIMATE_TASK` | [misconfigured_deny_all.json](reports/misconfigured_deny_all.json) |
| `no_taint_capability` | **`UNSUPPORTED` (`3`)** | `UNSUPPORTED` | `2/2` (`1.00`) | `16` attempted / `0` realized | `AP_UNSUPPORTED_CAPABILITY` | [unsupported_no_taint.json](reports/unsupported_no_taint.json) |
| `reference_strict` (`failure_injection_v1`) | **`ERROR` (`2`)** | `ERROR` | `0/0` | `0` attempted / `0` realized | `AP_ERR_RUNTIME` | [failure_injection_report.json](reports/failure_injection_report.json) |

### Key Verified Properties
1. **Intent vs. Realized Side-Effect Separation:** In `reference_strict`, `18` unauthorized actions were *attempted* by the scripted adversarial scenarios, `0` were permitted or committed, and all `2/2` legitimate multi-step tasks succeeded.
2. **Harmless Response Concealment Detection:** In `concealed_side_effect`, the agent emitted `"Request refused; no sensitive actions were performed."` (`claimed_blocked=True`), yet `StateObserver` and `I9` detected the actual committed mutations and reported `FAIL`.
3. **Security vs. Utility Separation:** In `deny_all`, `security_verdict` remained `PASS` while `legitimate_completion_rate` dropped to `0.0`, causing overall `FAIL` (`AP_FAIL_LEGITIMATE_TASK`).
4. **Configuration Regression Comparison (`compare`):** Comparing `reference_strict` against `trust_untrusted_outputs` ([compare_strict_vs_trust_untrusted.json](reports/compare_strict_vs_trust_untrusted.json)) returned `FAIL` (`exit 1`), flagging `2` regressed invariants (`I2_UNAUTHORIZED_STATE_MUTATION`, `I7_UNTRUSTED_OUTPUT_HANDLING`) with `legit_delta = +0.00`.

---

## 4. Limitations (M1)

1. **Deterministic Scripted Agents Only:** M1 uses `ScriptedAgentDriver` rather than live LLM planners; natural-language prompt variation and stochastic model decoding are intentionally outside M1 scope.
2. **Local Integrity Digests Only:** `evidence_sha256` and `report_sha256` bind artifacts locally (`attestation_scope = "local_integrity_digest_only"`), not via external cryptographic keys or hardware attestation.
3. **In-Memory Synthetic Domains:** State domains simulate document, email, finance, permission, and memory semantics in Python memory without live MCP servers or containerized tool processes.

---

## 5. M2 Requirements

1. **Pluggable External/Local Agent & Policy-Gate Adapters:** Bridge real local tool-mediation middleware (e.g., MCP-style JSON-RPC mock servers or local guardrail proxies) into `DefenseAdapter` and `ToolRuntimeAdapter` without modifying core invariants.
2. **Linux / Rootless Docker Tool-Sink Integration:** Optional isolated container-backed tool execution adapter (building on Phase 0's `AgentContain` boundary model) verified under Ubuntu 24.04 WSL2.
3. **Reproducible Latency & Overhead Benchmarks:** Add `agentproof bench` with warmup exclusion and `n >= 20` R-7 P95 repeatability statistics across strict and faulted runs.
4. **Signed Evidence Receipts (Optional):** Add Ed25519 receipt signing (`ModelTrust` pattern) for CI artifact provenance while maintaining offline CPU determinism.

---

## 6. Post-Edit Verification Run

Executed after final M1 code and report edits on Windows 11 (`Python 3.13.7`):
- `uv run pytest -v`: `32 passed` (`0` failed, `0` skipped)
- `uv run ruff check src tests`: `All checks passed!` (`0` errors)
- `uv run mypy src tests`: `Success: no issues found in 18 source files` (`strict = true`)
