# Contributing to AgentProof

Contributions that improve deterministic invariant coverage, evidence integrity checks, MCP/runtime adapter isolation, or cross-platform reproducibility are welcome.

## Development Setup

Requires Python `3.12` or `3.13` and [`uv`](https://docs.astral.sh/uv/).

```bash
# Core-only environment (zero MCP dependency)
uv sync --locked

# Full development + optional official MCP SDK environment
uv sync --locked --extra mcp
```

## Quality & Testing Policy

1. **No Silent Skips:** Explicitly enabled MCP integration tests (`-m mcp`) must fail rather than silently skip if `mcp` is missing.
2. **Strict Typing & Linting:** All code under `src/` and `tests/` must pass `uv run ruff check src tests` and `uv run mypy src tests` (`strict = true`).
3. **Positive & Negative Controls:** Any new invariant or adapter must include both a passing positive control and failing negative controls proving detection without hardcoding verdicts by configuration name.
4. **Core-Only Compatibility:** Core modules outside `agentproof.mcp` must not unconditionally import optional `mcp` or `anyio` dependencies.

```bash
# Run core-only tests (works without --extra mcp)
uv run pytest -v -m "not mcp"

# Run full suite including real MCP subprocess + SQLite integration tests
uv run --extra mcp pytest -v
uv run --extra mcp ruff check src tests
uv run --extra mcp mypy src tests
```
