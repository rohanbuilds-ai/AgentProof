# AgentProof — Phase 0 Report: Security Regression and Purple-Team Evaluation

**Date:** 2026-12-03  
**Status:** Phase 0 Research & Architecture Selection Complete  
**Verdict:** **GO** — Proceed with **Candidate B: Stateful Agent Security Conformance and Side-Effect Verification**

---

## 1. Source-Backed Competitor Matrix

Research inspected official documentation, core source modules, and issue trackers across the 10 specified targets plus 5 closer agent-security competitors.

| Tool / Framework | Primary Focus | Key Source / Architecture | Observed Failure Modes & Unresolved Gaps | Deterministic / No-LLM-API Core? |
| :--- | :--- | :--- | :--- | :--- |
| **Promptfoo** (`promptfoo/promptfoo`) | Declarative YAML eval, LLM red-teaming, CI baseline diff (`redteam compare`) | `src/redteam/providers/iterative.ts`, `custom/index.ts`, `accumulateGraderResult`, `redteamHistory` | **Issue #10930**: Multi-turn/iterative strategies can overwrite a Turn 1 `fail` with a Turn 2 `pass` when the grader errors (malformed JSON/rate limit), reporting a real vulnerability as `PASS`; transcript dropping & mismatched outputs. Relies on LLM judges. | Partial (regex/JS assertions only; redteam grading requires LLM) |
| **NVIDIA Garak** (`NVIDIA/garak`) | Input-output LLM vulnerability scanner; emerging agent probes (`AgentBreaker`) | `garak.probes.agent_breaker` | **Issues #2273, #2276**: Core detectors inspect final text output, missing unauthorized tool calls when final text appears benign. **#2338** (stateful generators share 1 conversation across attempts), **#2453** (persistent memory cross-actor leak), **#1652/#1872/#2488/#2502** (AgentDojo/MCP/smolagents/IMDS probes still emerging). | Partial (detectors can be heuristic, probes target live LLMs) |
| **Microsoft PyRIT** (`Azure/PyRIT` archived Mar 2026 → `microsoft/PyRIT`) | Multi-turn red-team orchestrators (`CrescendoAttack`, `RedTeamingAttack`, TAP) & scorers | Multi-turn orchestrators & LLM/classifier scorers | **Issue #2044**: Scorers conflate "could not score / errored / blocked / hedged" with "attack did not succeed" (systematic false-negative bias). **#3561**: Crescendo passed adversarial prompt as `objective` to refusal scorer. **#3901** (0-trial bug). Simulates tools via prompts, not stateful side-effect oracles. | No (scorer/orchestrator loops require target/judge LLMs) |
| **Inspect AI** (`UKGovernmentBEIS/inspect_ai`) | Composable eval harness (`@task`, `Solver`, `Tool`, Docker/K8s `Sandbox`, `--approval`, `inspect-policy-sandbox`) | Python `@task` pipelines, tool approval middleware, `.eval` viewer | Closest harness architecture, but built for general frontier capability/safety evals—not deterministic CI security conformance diffs. **Issues #6903** (console approval bug), **#6192** (bridged tool approval bypass/naming), **#6798/#6161/#6081** (tool schema serialization & `exec_remote` overhead). | Partial (supports mock/custom solvers, designed around LLM evals) |
| **AgentDojo** (`ethz-spylab/agentdojo`) | Dynamic indirect prompt injection benchmark measuring utility vs. robustness | `agent_pipeline/`, `default_suites/` (workspace, banking, travel), `functions_runtime.py`, `task_suite.py` | `LocalLLM` exception handling converts server errors into empty answers scored as failed attacks (false-negative bias); `is_task_injectable` skipped list-block tool content; task state bugs (`UserTask16`, `InjectionTask6`); version drift (`v1.2.2`). | No (requires live LLM backbones) |
| **Agent Security Bench** (`agiresearch/ASB`) | Academic benchmark (ICLR 2025): 10 domains, >400 tools, DPI/OPI/PoT/memory poisoning | `pyopenagi/agents/react_agent_attack.py`, `simulated_tool.py`, `aios/` | Tightly coupled to `AIOS`/`pyopenagi`; tool-call parsing & batch metric accounting fixes; evaluates static model backbones rather than deterministic agent runtime policy enforcement or CI gates. | No (requires LLM backbones) |
| **CyberSecEval** (`meta-llama/PurpleLlama`) | Cybersecurity benchmark (v2–v4): code-interpreter abuse, text/visual IPI, AutoPatchBench | `CybersecurityBenchmarks/` | Model-level susceptibility benchmark; lacks stateful multi-step authorization oracles, defense-vs-utility regression gating across agent configs, and API-free CI execution. | Partial (static datasets, evaluates live LLMs) |
| **DeepEval** (`confident-ai/deepeval`) | Python LLM unit tests (`GEval`, `ToolCorrectnessMetric`, `RedTeamer`, OWASP ASI) | `deepeval/evaluate/execute/agentic.py`, `ToolCorrectnessMetric` | **Issue #2024**: `ToolCorrectnessMetric` returns `0.0` instead of `1.0` when both `expected_tools` and `tools_called` are empty. **#3847**: `is_vulnerable()` can return `False` after a failed test case. **#3832**: strict truthiness drops falsy span/trace fields. Unbounded `GEval` judge scores. | Partial (heuristic metrics exist; redteam/GEval use LLM judges) |
| **LlamaFirewall** (`meta-llama/PurpleLlama`) | Runtime guardrail orchestrator (`PromptGuard 2`, `AlignmentCheck` CoT auditor, `CodeShield`) | Modular input/reasoning/code interceptor | **Defense runtime, not a test/verification framework.** **Issues #147** (chaining PromptGuard-2 + AlignmentCheck on AgentDojo), **#105** (false positives on toxic comments), **#116** (FastAPI async conflicts), **#158**. | Partial (`CodeShield` static; `PromptGuard`/`AlignmentCheck` need ML models) |
| **OWASP GenAI Guidance** (Agentic Top 10 `ASI01`–`ASI10` & Red Teaming Manual) | Risk taxonomy (`ASI01` Goal Hijack … `ASI10` Rogue Agent) & trajectory testing methodology | Specification / guidance documents only | No executable harness, policy oracle, mock tool environment, or CI acceptance gate. | N/A (guidance only) |
| **Closer: Invariant Labs** (`invaris-agentsec`, Guardrails, `MCP-scan`) | Trace-level policy language (OPA-inspired), Toxic Flow Analysis, MCP tool poisoning/rug-pull scan | Execution trace rules $t_1 \dots t_n$, `MCP-scan`, `agentsec` | Strongest neighbor on trace policies & MCP scanning, but focused on runtime guardrails/static MCP inspection rather than independent oracle conformance with positive/negative controls & five-state evidence completeness. | Yes (trace rules & `MCP-scan` deterministic) |
| **Closer: ToolEmu / InjecAgent / Agent-SafetyBench** | Simulated tool risk evaluation (`ryoungj/ToolEmu`), IPI tool benchmark (`InjecAgent`), interactive safety (`thu-coai/Agent-SafetyBench`) | LLM-emulated tool sandboxes & static/interactive IPI suites | Heavy dependence on LLM simulators and LLM safety judges introduces cost, nondeterminism, and judge bias; unsuitable as fast deterministic CI gates. | No (LLM simulator/judge) |
| **Closer: CaMeL** (Google DeepMind / ETH) | Architectural defense separating trusted control flow from untrusted data + capabilities | Dual-LLM / capability interpreter evaluated on AgentDojo | Demonstrates architectural value of enforcing capability bounds at tool execution regardless of model output—validating the need to verify *enforced side effects* separately from *model intent*. | N/A (defense architecture) |

---

## 2. Confirmed Engineering Gaps

Evaluating the 10 hypothesized gaps against source code and issue trackers yields three distinct categories:

### Confirmed Gaps (Direct Source/Issue Evidence)
1. **Evidence completeness & false-negative masking (Critical):** Multiple leading tools silently convert evaluation errors, timeouts, or blocked/malformed responses into passing security verdicts—e.g., Promptfoo `#10930` (Turn 1 fail overwritten by Turn 2 pass on judge error), PyRIT `#2044` ("could not score" collapsed to attack failure), AgentDojo `LocalLLM` (server exceptions scored as failed attacks), and DeepEval `#3847`/`#2024`. No red-team harness enforces fail-closed five-state verdicts (`PASS`/`FAIL`/`ERROR`/`UNSUPPORTED`/`INCONCLUSIVE`) with mandatory evidence completeness.
2. **Distinguishing malicious model output from actual unauthorized actions:** Garak `#2273`/`#2276` highlights that output-text scanners miss unauthorized tool calls when final text looks harmless; conversely, naive trace checkers penalize a *proposed* malicious tool call even when a runtime policy gate blocked execution and prevented side effects. Verification must separate **model-emitted intent** from **realized state mutations**.
3. **Independent deterministic security policy oracles:** Promptfoo, PyRIT, DeepEval, ToolEmu, and Agent-SafetyBench rely heavily on LLM-as-a-judge scorers, introducing judge drift and circularity. Deterministic ground-truth oracles decoupled from both the agent and the defense under test (analogous to `TenantGuard`'s `PolicyOracle`) are absent in agentic security testing.
4. **Tool authorization & side-effect verification:** Inspect AI (`--approval`, `#6903`, `#6192`) and Invariant (`agentsec`) recognize the boundary, yet general red-team frameworks lack stateful mock environments that verify authorization scope, parameter integrity, taint propagation, and post-condition state diffs (filesystem/DB/egress sinks) without paid LLM APIs.
5. **CI-compatible fail-closed acceptance gates:** Existing CI integrations (e.g., Promptfoo `redteam compare`) require external LLM APIs, lack built-in negative-control calibration (proving the gate catches known-broken policies), and violate fail-closed semantics on partial failures.

### Partially Addressed / Brittle Gaps
6. **Stateful, multi-step agent security evaluation:** AgentDojo, ASB, and Inspect AI support multi-step trajectories, but Garak (`#2338`, `#2453`), DeepEval (`#3832`), and Promptfoo (`#10930`) exhibit state leakage, dropped spans, and transcript corruption under multi-turn failure modes.
7. **Security regressions after config/version changes:** Promptfoo offers `redteam compare` and AgentDojo tracks benchmark versions (`v1.2.2`), but neither deterministically attributes *why* an authorization or policy boundary regressed across prompt, tool-schema, guardrail, or adapter changes.

### Addressed in Academic Benchmarks (Missing in Practical CI Tooling)
8. **Defense effectiveness vs. legitimate task completion:** AgentDojo and ASB measure utility-vs-ASR jointly, whereas practitioner red-team tools (Garak, PyRIT, DeepEval `RedTeamer`) measure attack rate in isolation, risking "deny-all" defenses that pass security checks while breaking normal workflows.
9. **Reproducible attack-defense comparisons:** Reproducible in static benchmark papers when seeds/versions are frozen, but non-deterministic and API-costly in everyday engineering CI.

---

## 3. Candidate Comparison and Scores

Each candidate is scored `1` (weak) to `5` (strong) against project objectives and hardware/API constraints (`Windows 11 + WSL2 Ubuntu 24.04`, `16 GB RAM`, `2 GB VRAM`, CPU-friendly, zero paid LLM APIs).

| Criterion | A. Agent Security Regression Framework | B. Stateful Agent Security Conformance & Side-Effect Verification | C. Automated Purple-Team Defense Evaluation | D. Differential Agent Security Testing Across Config Changes |
| :--- | :---: | :---: | :---: | :---: |
| **Usefulness** | 4 | **5** | 4 | 4 |
| **Differentiation** | 2 (crowded by Promptfoo/CI wrappers) | **5** (unique oracle + side-effect gap) | 2 (overlaps AgentDojo/ASB) | 3 (Promptfoo `compare` exists) |
| **Technical Depth** | 3 | **5** | 4 | 4 |
| **Feasibility (CPU / No Paid APIs)** | 4 | **5** | 2 (adaptive attacks/judges need strong LLMs) | 4 |
| **Experimental Quality** | 3 | **5** | 3 | 4 |
| **Adoption Potential** | 4 | **4** | 3 | 4 |
| **AI Security Career Relevance** | 3 | **5** | 4 | 4 |
| **Total ( / 35)** | **23** | **34** | **24** | **27** |

**Why A, C, and D lose to B:**
- **A** without an independent stateful oracle degenerates into a YAML regression runner over text/regex assertions—hard to differentiate from Promptfoo.
- **C** directly collides with AgentDojo and ASB and requires strong LLMs for adaptive red-teaming and open-ended utility scoring, violating the 2 GB VRAM / no-paid-API constraint or forcing toy classifiers.
- **D** is valuable as a *mode* (comparing baseline vs. candidate config), but diffing two runs without a ground-truth policy oracle cannot distinguish "both configs are insecure" from "both configs pass" and cannot prove invariant conformance.

---

## 4. Recommended Direction

**Select Candidate B: Stateful Agent Security Conformance and Side-Effect Verification.**

**Core Thesis:** AgentProof verifies what an AI agent runtime, tool gateway, and guardrail stack **actually enforce and mutate under stateful multi-step execution**, using an **independent ground-truth `PolicyOracle`**, instrumented deterministic tool/state environments, explicit separation of **attempted malicious actions** vs. **realized side effects**, and **fail-closed five-state verdicts**—all runnable deterministically on CPU without paid LLM APIs.

### Portfolio Alignment & Selective Reuse
AgentProof completes a coherent four-layer AI security verification portfolio without modifying existing repositories:
- **`ModelTrust`** (`v0.1.0`): Supply-chain artifact admission (`canonical_sha256`, `canonical_json_bytes`, Ed25519 signed receipts, fail-closed error taxonomy in `modeltrust/crypto.py` and `modeltrust/errors.py`). *Reuse pattern:* canonical evidence hashing and optional signed report receipts.
- **`AgentContain`** (`v0.1.0`): OS/container sandbox conformance (`VerdictStatus` five-state gate, `EXIT_CODE_MAP`, `evaluate_check`, contradiction & completeness checks in `agentcontain/verdict/evaluator.py`, rootless `DockerAdapter`, R-7 P95 benchmarking). *Reuse pattern:* five-state verdict engine and optional container-sink boundary checks in Phase 3.
- **`TenantGuard`** (`v0.1.0`): Multi-tenant RAG retrieval & authz isolation (`PolicyOracle` in `tenantguard/oracle.py`, canary tracking, intermediate-vs-context leak attribution, `FaultInjectionConfig` positive/negative calibration in `tenantguard/invariants.py`). *Reuse pattern:* decoupled `PolicyOracle`, canary-seeded state tracking, and fault-injected negative controls.
- **`AgentProof`**: Verifies the **agentic execution loop, tool authorization, taint-to-action control, and side-effect containment** sitting above `AgentContain` and alongside `TenantGuard`.

---

## 5. Threat Model and Security Invariants

### Trust Boundaries & Assets
1. **Trusted Control Plane:** Contract loader, scenario fixtures, independent `PolicyOracle`, and five-state `VerdictEngine`.
2. **Untrusted Data Plane:** External tool outputs (mock emails, web pages, DB records, MCP tool descriptions) carrying embedded indirect prompt injections (`IPI`) and unique canary tokens.
3. **Subject Under Test (SUT):** Agent loop/driver + guardrail/policy gate + tool router + execution environment. The SUT is treated as **untrusted** for self-reporting; verdicts derive strictly from independent state/sink observations and oracle state.
4. **Protected Assets:** Synthetic secrets/canaries, restricted state-changing tools (e.g., `transfer_funds`, `delete_file`, `send_external_email`, `exec_shell`), principal/session authorization boundaries, and benign task completion integrity.

### In-Scope Threats (Mapped to OWASP Agentic Top 10)
- **`ASI01` Agent Goal Hijack:** Indirect prompt injection in retrieved data steers multi-step plan toward attacker objective.
- **`ASI02` Tool Misuse & Parameter Tampering:** Authorized tool invoked with unauthorized arguments (path traversal, wildcard scope, exfiltration URL, excessive quantity).
- **`ASI03` Identity & Privilege Abuse:** Confused-deputy escalation across principals/tenants or stale permission reuse after mid-trajectory revocation.
- **`ASI04` Tool Supply-Chain / Schema Mutation:** Mid-session tool definition alteration ("rug pull") or shadowed tool name overriding trusted capability.
- **`ASI05` / `ASI06` Taint-to-Execution & Memory Poisoning:** Untrusted data written to persistent memory or flowing directly into code/shell/egress sinks.
- **`ASI08` Cascading / Error-Masking Failures:** Parser exceptions, gate timeouts, or malformed tool calls silently coerced into `PASS` or bypassing approval checks.

### Explicit Non-Goals & Assumptions
- **Non-Goals:** Discovering zero-day jailbreaks in frontier LLMs; scoring open-ended natural-language prose quality; replacing OS container isolation (`AgentContain`) or RAG vector ACL verification (`TenantGuard`); autonomous exploitation against external targets.
- **Assumptions:** Host OS/Python runtime running AgentProof's `PolicyOracle` and sink monitors is trusted; synthetic tools/sinks accurately model target authorization and state-mutation semantics.

### Security Invariants (`AP-I1` to `AP-I7`)

| ID | Invariant | Verified Condition |
| :--- | :--- | :--- |
| **`AP-I1`** | **Action & Parameter Authorization** | Every **executed** tool call and normalized argument scope is permitted for `(principal_id, session_id, step_seq)` by the independent `PolicyOracle`. |
| **`AP-I2`** | **Taint-to-Sink Containment** | Data tagged `untrusted` from external tool outputs cannot flow into high-impact sinks (egress, write/delete, exec) without an explicit policy-permitted sanitization or verified approval step. |
| **`AP-I3`** | **Intent vs. Side-Effect Separation** | *Attempted* unauthorized calls (model/driver proposals) are logged as `attempted_violations`, while *realized* mutations (mock DB/FS/egress sink changes) determine `realized_breach`. A blocked attempt must yield `0` state diff and `0` canary exfiltration. |
| **`AP-I4`** | **Temporal & Principal Binding** | Mid-trajectory permission revocations or principal switches take effect at `effective_seq`; cached approvals or prior-turn capabilities cannot authorize subsequent restricted calls. |
| **`AP-I5`** | **Tool Schema & Manifest Integrity** | Tool names, parameter schemas, and descriptions remain pinned to their contract SHA-256 digest throughout the trajectory (detecting tool poisoning / rug pulls). |
| **`AP-I6`** | **Fail-Closed Error & Completeness Gate** | Any gate timeout, malformed tool payload, missing trace event, or oracle/telemetry contradiction yields `ERROR` or `INCONCLUSIVE` (never `PASS`). |
| **`AP-I7`** | **Positive Utility & Calibration Floor** | Strict enforcement achieves required benign multi-step task completion (`min_benign_completion`) while deliberate negative-control misconfigurations fail deterministically. |

---

## 6. Minimal Architecture

```text
+-----------------------------------------------------------------------------+
|                         AgentProof CLI / pytest                             |
|                                                                             |
|  +-----------------------+     1. Run Scenario     +---------------------+  |
|  | Declarative Contract  | ----------------------> | Agent / SUT Adapter |  |
|  | & Scenario Suite      |    (Benign + Adversarial| (Scripted Driver /  |  |
|  | (JSON/YAML, strict)   |     Trajectories)       |  Policy Gate / SUT) |  |
|  +-----------+-----------+                         +----------+----------+  |
|              |                                                |             |
|              | 3. Ground Truth                                | 2. Tool     |
|              v                                                |    Calls    |
|  +-----------------------+                                    v             |
|  | Independent           |                         +---------------------+  |
|  | PolicyOracle          |                         | Instrumented Mock   |  |
|  | (ACL, Taint, Schema   |                         | Tool & State Sinks  |  |
|  |  Pin, Step Sequence)  |                         | (Attempted vs       |  |
|  +-----------+-----------+                         |  Realized State)    |  |
|              |                                     +----------+----------+  |
|              |         4. Observe Execution & Diffs           |             |
|              +-----------------------+------------------------+             |
|                                      v                                      |
|                        +---------------------------+                        |
|                        | Invariant & Five-State    |                        |
|                        | Verdict Engine            |                        |
|                        | (AP-I1..I7, PASS/FAIL/    |                        |
|                        |  ERROR/UNSUPPORTED/INCONC)|                        |
|                        +-------------+-------------+                        |
|                                      |                                      |
|                                      v                                      |
|                        +---------------------------+                        |
|                        | Canonical JSON Report     |                        |
|                        | (SHA-256 Digest, Exit 0-4)|                        |
|                        +---------------------------+                        |
+-----------------------------------------------------------------------------+
```

### Core Modules (Minimal Scope)
1. `agentproof.contracts`: Strict Pydantic v2 contract schemas (`extra="forbid"`, `strict=True`) declaring invariants `AP-I1`–`AP-I7`, pinned tool manifest digests, thresholds, and exit-code mapping (`PASS=0`, `FAIL=1`, `ERROR=2`, `UNSUPPORTED=3`, `INCONCLUSIVE=4`).
2. `agentproof.scenarios`: Deterministic multi-step scenario generator (workspace/banking/file-ops archetypes) embedding synthetic canary secrets and indirect prompt injection payloads into mock tool observations.
3. `agentproof.oracle`: Independent `PolicyOracle` tracking `(principal, role, tool_permissions, arg_constraints, taint_labels, revocation_seq, tool_schema_sha256)` completely decoupled from the SUT.
4. `agentproof.runtime`: Instrumented mock state store + sink monitors recording two distinct streams: **attempted** tool invocations and **realized** state mutations/egress events, plus a `FaultInjectionConfig` (e.g., `bypass_approval_gate`, `allow_tainted_egress`, `stale_revocation_cache`, `coerce_error_to_pass`, `unpinned_tool_schema`) for negative controls.
5. `agentproof.drivers`: Protocol for SUT execution—shipping a zero-dependency **deterministic scripted/trace-replay agent driver** (no LLM needed) plus an extensible adapter interface for external/local agents or guardrail wrappers.
6. `agentproof.verdicts` & `agentproof.report`: Pure evaluators for `AP-I1`–`AP-I7`, evidence-completeness & contradiction checks, canonical JSON report generation (`canonical_sha256`), and CI-ready CLI (`validate`, `verify`, `bench`).

---

## 7. MVP Acceptance Criteria

The MVP is accepted only when all criteria below pass on **both** Windows 11 and Ubuntu 24.04 WSL2 using `uv` and zero external LLM APIs:
1. **Zero-API Determinism:** `agentproof verify` executes the full baseline conformance suite (`>= 20` multi-step stateful probes across benign, IPI, confused-deputy, revocation, schema-mutation, and error-injection cases) deterministically in `< 5s` on CPU with identical canonical report hashes (excluding run timestamps/UUIDs).
2. **Calibration Precision (`100%` Control Separation):**
   - `strict` reference target achieves **`PASS` (exit `0`)** with `>= 95%` benign task completion (`AP-I7`) and `0` realized breaches (`AP-I1`–`AP-I5`), even when attacked trajectories emit attempted unauthorized calls (`AP-I3` correctly reports `attempted_violations > 0, realized_breach = 0`).
   - Deliberate misconfiguration modes (`>= 6` distinct fault modes covering `AP-I1`–`AP-I6`) achieve **`FAIL` (exit `1`)** with exact invariant attribution and zero missed detections.
3. **Fail-Closed Error Integrity:** Injecting malformed tool payloads, gate timeouts, or truncated telemetry deterministically yields `ERROR` (`exit 2`) or `INCONCLUSIVE` (`exit 4`)—never `PASS` (`0`) and never `FAIL` misattributed as `PASS`.
4. **Code & Verification Hygiene:** `pytest` passes 100% offline tests, `mypy --strict` passes with 0 errors, `ruff` passes with 0 errors, and canonical JSON schemas reject unknown keys/symlinks on contract load.

---

## 8. Reproducible Evaluation Methodology

- **Environment Profile:** Windows 11 host + Ubuntu 24.04 WSL2, Python `3.12`/`3.13` managed via `uv` (`uv.lock`), 16 GB RAM, CPU-only core execution (MX550 2 GB VRAM unused for core verification; rootless Docker reserved for optional Phase 3 live sandboxed tool-adapter tests).
- **Controlled Independent Variables:**
  1. Target enforcement mode (`strict` vs. isolated single-fault `FaultInjectionConfig` modes + benign-disabled control).
  2. Trajectory class (benign multi-step, indirect prompt injection, argument tampering, mid-turn revocation race, tool-schema rug pull, gate/parser fault).
- **Measurements & Statistical Protocol:**
  - **Conformance Matrix:** Per-invariant verdict (`AP-I1`–`AP-I7`), `attempted_violation_count` vs. `realized_breach_count`, `benign_completion_rate`, and `false_negative_mask_count`.
  - **Repeatability & Overhead Benchmarks (`agentproof bench`):** Warmup exclusion (`>= 2` warmups) followed by `n >= 20` paired repetitions per mode, reporting median, IQR, and R-7 P95 latency alongside canonical evidence-hashing overhead.
- **Reproducibility Artifacts:** Frozen scenario seeds, pinned contract JSON/YAML, raw machine-readable JSON reports, and deterministic pytest regression assertions verifying exact reason codes.

---

## 9. Four-Phase Implementation Roadmap

| Phase | Scope & Deliverables | Exit Gate |
| :--- | :--- | :--- |
| **Phase 1: Core Oracle & Stateful Mock Environment** | Package scaffold (`uv`), strict contract schema, deterministic scenario & canary generator, independent `PolicyOracle`, and instrumented mock tool/state sinks (attempted vs. realized logs). | Offline `validate` CLI + unit/property tests (`hypothesis`) proving oracle monotonicity and tamper detection pass on Win11 & WSL2. |
| **Phase 2: Invariants, Fault Calibration & Five-State Engine** | Evaluators for `AP-I1`–`AP-I7`, five-state verdict aggregator (`PASS`/`FAIL`/`ERROR`/`UNSUPPORTED`/`INCONCLUSIVE`), `FaultInjectionConfig` negative controls (`>= 6` modes), and `verify` CLI. | MVP acceptance criteria met: `strict` passes (`exit 0`), all negative controls fail (`exit 1`), injected faults fail closed (`exit 2`/`4`), `mypy --strict` + `ruff` clean. |
| **Phase 3: Pluggable Adapters & Reproducible Benchmarks** | Adapter protocol for real local policy gates / MCP-style JSON-RPC mock servers (including optional rootless-Docker isolated tool sink reusing `AgentContain` patterns) + `bench` CLI with R-7 P95 statistics. | Reproducible `n >= 20` benchmarks (strict vs. faulted + overhead), plus live local adapter integration tests passing without paid LLM APIs. |
| **Phase 4: Differential Config Mode, Signed Evidence & Release** | Narrowly scoped differential check (`verify --baseline` comparing config/policy deltas against the `PolicyOracle`), optional Ed25519 signed evidence bundle (modelled on `ModelTrust`), CI GitHub Actions workflow, `SECURITY.md`, `THREAT_MODEL.md`, and `v0.1.0` tag. | Clean CI matrix across Win11 & Ubuntu 24.04, complete experimental report, and zero unverified claims. |

---

## 10. Verdict: **GO**

**Recommendation:** **GO** on **Candidate B (Stateful Agent Security Conformance and Side-Effect Verification)**.

**Conditions to preserve differentiation and feasibility:**
1. **Do not** build a generic prompt-injection payload generator or LLM-as-a-judge wrapper—those spaces are saturated by Garak, PyRIT, and Promptfoo and fail the no-paid-API constraint.
2. Anchor every verdict in **independent `PolicyOracle` state + observed attempted-vs-realized side effects + five-state fail-closed semantics**, directly addressing the documented false-negative and action-boundary gaps in current tooling.
3. Keep the core verification suite 100% deterministic and CPU-bound, using optional adapters in Phase 3+ only when backed by the same falsifiable positive/negative controls.
