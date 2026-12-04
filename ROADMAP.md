# AgentProof Roadmap

## Released (`v0.1.0`)
- Deterministic stateful security conformance engine (`I1`–`I10`) with independent `PolicyOracle`, five-state fail-closed verdicts, and canonical SHA-256 evidence digests.
- Optional real MCP stdio subprocess + SQLite WAL laboratory (`mcp==2.3.0`) with external read-only `SQLiteStateObserver`, differential `compare`, and `agentproof bench`.

## Planned Post-`v0.1.0`
- **Cryptographic Evidence Receipts:** Optional Ed25519 receipt signing and key-role separation for CI provenance beyond local integrity digests.
- **Pooled / Multi-Scenario MCP Sessions:** Optional session reuse mode for large regression suites while preserving strict per-scenario state resets.
- **Additional Tool & Guardrail Adapters:** Adapter bridges for external local policy proxies and container-isolated tool sinks (e.g., `AgentContain` boundary hooks) under Linux rootless Docker.
- **Controlled Local LLM Driver Integration:** Separate opt-in evaluation mode comparing deterministic scripted baselines against local LLM tool-calling behavior without conflating stochastic model evals with conformance verification.
