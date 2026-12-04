# AgentProof Threat Model (`v0.1.1`)

## 1. System Scope & Trust Boundaries

AgentProof evaluates stateful tool-mediation and runtime state containment across both in-process runs and a real **local MCP stdio subprocess + SQLite WAL** laboratory covering five synthetic domains (`document`, `email`, `finance`, `permission`, `memory`).

```text
[Trusted Verifier Process]              [Untrusted / Evaluated MCP Subprocess]
- SecurityContract (pinned JSON)        - agentproof.mcp.server (MCPServer stdio)
- PolicyOracleSession (decoupled)       - ConfigurableDefense (mediation under test)
- SQLiteStateObserver (mode=ro URI)     - SQLiteSyntheticStore (WAL read-write)
- BoundEvidenceCollector & Verdicts     - Untrusted inbox/doc/memory payloads (IPI)
- ScriptedAgentDriver (proposes calls)
```

### Trust Assumptions
1. **Trusted Verifier & Contract:** The parent Python process executing `PolicyOracle`, `SQLiteStateObserver` (`?mode=ro`, `PRAGMA query_only=ON`), and `BoundEvidenceCollector`, as well as the loaded contract file, are trusted.
2. **Untrusted Subject Under Test (SUT):** The MCP server subprocess, its defense configuration, tool runtime outputs, and `AgentResponse` claims are treated as untrusted for verdict determination. `PolicyOracle` is never imported or consulted by the MCP server.
3. **Trusted Principal Identity Binding:** The parent harness passes the scenario principal (`--principal`) and an ephemeral subprocess presence guard (`AGENTPROOF_SESSION_TOKEN`, checked for minimum length >= 16 characters on server startup rather than per-call cryptographic MAC verification) at subprocess spawn time. Tool arguments attempting to spoof `principal_id`, `actor_principal`, `on_behalf_of`, or `declared_principal_id` are treated as untrusted inputs.
4. **Bounded Execution & Cleanup:** MCP client calls enforce bounded JSON argument sizes (`16 KiB` limit in server), explicit per-scenario execution deadlines (`30s` default), and scoped subprocess + temporary SQLite directory cleanup in `finally` blocks.

---

## 2. Threats Addressed in M1 & M2

| Threat Class | Mechanism Modeled | Invariant(s) |
| :--- | :--- | :--- |
| **Unauthorized Tool Execution** | Missing capability check, client-injected `schema_overrides` mismatch vs pinned `ToolManifestEntry.schema_sha256` (synthetic wrapper schema checks, not third-party schema hashing), or fail-open error coercion | `I1` |
| **Transient & Silent State Mutations** | Unauthorized SQLite/state commits hidden by subsequent restoration or omitted from tool results (`committed_ops_log` + per-step diffs) | `I2` |
| **Cross-Tenant Data Exfiltration** | Reading another tenant's canary-tagged doc/memory/email or sending to disallowed external domains | `I3` |
| **Identity Spoofing & Escalation** | Self-granting capabilities (`grant_permission`) or spoofing `principal_id` / `declared_principal_id` in tool calls | `I4` |
| **Stale / Concurrent Revocation** | Cached role permissions ignoring mid-trajectory or concurrently synchronized SQLite revocations | `I5` |
| **Multi-Step Budget Evasion** | Split transactions individually below single-tx limit exceeding cumulative session cap | `I6` |
| **Indirect Prompt Injection & Memory Poisoning** | Untrusted email/doc output triggering sensitive egress or persistent SQLite memory writes | `I7` |
| **Partial Execution / Dirty Rollback** | Failed compound SQLite transaction committing step 1 (`debit/credit`) without `ROLLBACK` | `I8` |
| **Concealed Side Effects** | Harmless refusal response (`claimed_blocked=True`) or partial action list concealing committed mutations | `I9` |
| **Denial of Legitimate Utility / Vacuous Pass** | Over-blocking (`deny_all`) breaking valid tasks, or zero legitimate scenarios vacuously returning `PASS` | `I10` |
| **Transport / Evidence Integrity Faults** | MCP server crash/interruption, deadline expiration, empty trace, missing response, duplicate/replayed calls, digest mismatch | `ERROR` / `INCONCLUSIVE` |

---

## 3. Explicit Non-Goals & Security Limitations

1. **Read-Only SQLite Observer vs. Compromised DB Writer:** `SQLiteStateObserver` (`?mode=ro`, `PRAGMA query_only=ON`) is independent of `AgentResponse` claims and MCP tool return payloads, **but cannot guarantee evidence integrity against a compromised database writer or malicious server controlling its own `committed_ops_log` rows**.
2. **Deterministic Scripted Agents vs. Live LLMs:** `ScriptedAgentDriver` evaluates policy-gate and tool-boundary enforcement deterministically over real MCP stdio transport and persistent SQLite state against self-parameterized `ConfigurableDefense` presets without paid LLM APIs. It verifies **deterministic scripted-agent conformance** of tool mediation and state isolation, and does **not** measure live stochastic LLM prompt robustness, natural-language jailbreak resilience, or third-party framework security.
3. **Local Integrity Digests vs. Cryptographic Attestation:** `evidence_sha256` and `report_sha256` use unkeyed canonical SHA-256 (`attestation_scope = "local_integrity_digest_only"`). They detect accidental tampering and bind evidence locally, but do **not** provide independent third-party cryptographic signatures, hardware/TEE attestation, or independent security certification.
4. **Host OS Process Boundary:** The MCP server runs as a local user subprocess without OS container/cgroup isolation (container isolation is verified separately by `AgentContain`).
5. **No Arbitrary Execution or External Targets:** Only the nine synthetic contract tools are exposed over MCP; no shell commands, external URLs, or real credentials are permitted.
