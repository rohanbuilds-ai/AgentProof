# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in AgentProof (for example, a false-pass bypass in verdict aggregation, an evidence-binding flaw, a path-traversal or symlink handling bug in contract loading, or an MCP subprocess isolation defect), please report it privately via GitHub Security Advisories on `rohanbuilds-ai/AgentProof` rather than opening a public issue.

Please include:
1. Affected version or commit SHA.
2. Minimal reproduction contract or test case.
3. Observed vs. expected five-state verdict (`PASS`, `FAIL`, `ERROR`, `UNSUPPORTED`, `INCONCLUSIVE`).

## Security Scope & Guarantees

- **Local Integrity Digests Only:** `evidence_sha256` and `report_sha256` are unkeyed canonical SHA-256 digests (`attestation_scope = "local_integrity_digest_only"`). They detect accidental tampering and bind evidence locally, but do **not** provide independent cryptographic signatures or hardware/TEE attestation.
- **Read-Only SQLite Observer Boundary:** `SQLiteStateObserver` opens SQLite in read-only mode (`?mode=ro`, `PRAGMA query_only=ON`) independently of agent responses, but **cannot** guarantee evidence integrity against a compromised database writer or malicious server controlling its own `committed_ops_log` rows.
- **Deterministic Scripted Evaluation Only:** `v0.1.0` uses `ScriptedAgentDriver` over isolated synthetic domains and local stdio MCP subprocesses. It does **not** certify production security, universal agent safety, or live LLM robustness.
- **No External Targets:** AgentProof must only be executed against synthetic local environments and authorized test contracts.
