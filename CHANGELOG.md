# Changelog

All notable changes to AgentProof are documented in this file.

## [0.1.1] — 2026-12-04

### Security & Correctness Fixes
- Excluded `bool` values (`True`/`False`) in `ConfigurableDefense.observe_tool_result` cumulative spend tracking (`defenses.py`).
- Fixed self-transfer (`from_account == to_account`) double-credit money creation in `PolicyOracleSession` and `SyntheticEnvironment` (`oracle.py`, `environment.py`).
- Updated `PolicyOracleSession` to commit authorized `delete_document`, `grant_permission`, and `write_memory` mutations and reject empty `grant_permission` capabilities (`oracle.py`).
- Replaced `COUNT(*)` ID generation in `SQLiteSyntheticStore.write_memory` and `sent_emails` with `COALESCE(MAX(rowid), 0) + 1` collision-checked IDs (`mcp/sqlite_store.py`).
- Moved `I7` `supports_taint_tracking=False` `UNSUPPORTED` return after evidence SHA-256/completeness/`ERROR` verification, eliminated `I3` single-call double-counting, and aligned `I10` with `contract.min_legitimate_completion_rate` (`invariants.py`).
- Wired live permission lookups in in-process `verify_contract` (`engine.py`, `defenses.py`), observed SQLite diffs on MCP `is_error` responses (`mcp/client.py`), and qualified scripted-agent scope/session-token/schema limits in `README.md`, `THREAT_MODEL.md`, `M1_REPORT.md`, and `M2_REPORT.md`.

## [0.1.0] — 2026-12-04

### Added
- **Core Conformance Engine (M1):** Strict versioned JSON security contracts (`v1.0`) with duplicate-key, symlink, and bounded-size checks; decoupled `PolicyOracle`; synthetic 5-domain state (`document`, `email`, `finance`, `permission`, `memory`); independent `StateObserver.diff()`; canonical SHA-256 evidence binding; five-state fail-closed verdicts (`PASS`, `FAIL`, `ERROR`, `UNSUPPORTED`, `INCONCLUSIVE`); and `validate`, `verify`, `compare` CLI commands.
- **Real MCP Subprocess & SQLite Laboratory (M2):** Optional `mcp>=2.3.0,<3.0.0` stdio subprocess server/client integration, transactional SQLite WAL store (`committed_ops_log`), external read-only `SQLiteStateObserver`, extended differential `compare` reporting, and `agentproof bench` lightweight latency/repeatability benchmarking.
- **Security Audit Hardening & Release CI (M3):** Rejected `bool` type-confusion in transfer amounts, fixed `compound_transfer_and_notify` oracle commit ordering, enforced strict `observed_mutations`/`committed_operations`/`disclosed_canaries` correlation, prevented `0`-call vacuous adversarial `PASS` verdicts, preserved `ERROR` precedence over `INCONCLUSIVE`, upgraded `pytest>=9.0.3` (resolving `PYSEC-2026-1845`), and added cross-platform GitHub Actions CI (`ubuntu-24.04` and `windows-latest` on Python `3.12` and `3.13`).
