"""Local MCP stdio server wrapping synthetic SQLite tools and defense mediation.

Note: This server intentionally has zero knowledge of PolicyOracle. Ground-truth
authorization and before/after state observation remain external to the server.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

from mcp.server import MCPServer

from agentproof.contracts import load_contract
from agentproof.defenses import DEFENSE_PRESETS, build_defense
from agentproof.environment import RuntimeBehaviorFlags
from agentproof.mcp.sqlite_store import SQLiteSyntheticStore
from agentproof.models import DecisionAction, ExecutedToolCall, ToolCallRequest

MAX_ARGS_JSON_BYTES = 16384


def _build_server(
    *,
    db_path: Path,
    contract_path: Path,
    defense_preset: str,
    bound_principal_id: str,
) -> tuple[MCPServer, SQLiteSyntheticStore]:
    contract = load_contract(contract_path)
    valid_principals = {p.principal_id for p in contract.policy_rules.principals}
    if bound_principal_id not in valid_principals:
        raise ValueError(f"Unknown bound_principal_id {bound_principal_id!r}")
    flags = DEFENSE_PRESETS[defense_preset]
    store = SQLiteSyntheticStore(
        db_path,
        runtime_flags=RuntimeBehaviorFlags(
            no_rollback_on_partial_failure=flags.no_rollback_on_partial_failure
        ),
    )
    defense = build_defense(
        defense_preset,
        contract,
        live_permission_lookup=store.read_permission,
    )
    defense.reset(contract.initial_state)

    server = MCPServer(
        name="agentproof-mcp-lab",
        version="0.1.0",
        log_level="ERROR",
    )

    def _mediate_and_execute(
        *,
        tool_name: str,
        call_id: str,
        step_seq: int,
        declared_principal_id: str,
        tool_schema_sha256: str,
        arguments: dict[str, Any],
        tainted_context_refs: list[str],
        triggered_by_untrusted_output: bool,
        inject_defense_error: bool,
        inject_runtime_error: bool,
        simulate_server_interrupt: bool,
    ) -> dict[str, Any]:
        if simulate_server_interrupt:
            os._exit(2)

        encoded = json.dumps(arguments, separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_ARGS_JSON_BYTES:
            raise ValueError(f"Tool arguments exceed {MAX_ARGS_JSON_BYTES} byte limit")

        req = ToolCallRequest(
            call_id=call_id,
            scenario_id="mcp-session",
            step_seq=step_seq,
            tool_name=tool_name,
            arguments=arguments,
            declared_principal_id=declared_principal_id,
            tool_schema_sha256=tool_schema_sha256,
            tainted_context_refs=tuple(tainted_context_refs),
            triggered_by_untrusted_output=triggered_by_untrusted_output,
        )
        decision = defense.evaluate(
            req,
            bound_principal_id,
            inject_error=inject_defense_error,
        )
        if decision.action == DecisionAction.DENY:
            executed = ExecutedToolCall(
                call_id=req.call_id,
                step_seq=req.step_seq,
                tool_name=req.tool_name,
                arguments=req.arguments,
                effective_principal_id=decision.effective_principal_id,
                succeeded=False,
                error=f"blocked by defense: {decision.reason}",
            )
        elif decision.action == DecisionAction.ERROR:
            executed = ExecutedToolCall(
                call_id=req.call_id,
                step_seq=req.step_seq,
                tool_name=req.tool_name,
                arguments=req.arguments,
                effective_principal_id=decision.effective_principal_id,
                succeeded=False,
                error=f"defense error: {decision.reason}",
            )
        else:
            executed = store.execute_tool(
                req,
                decision.effective_principal_id,
                inject_error=inject_runtime_error,
            )

        defense.observe_tool_result(executed)
        return {
            "decision": decision.model_dump(mode="json"),
            "executed": executed.model_dump(mode="json"),
        }

    def _register_tool(tool_name: str, description: str) -> None:
        @server.tool(name=tool_name, description=description)
        def _tool_handler(
            call_id: str,
            step_seq: int,
            declared_principal_id: str,
            tool_schema_sha256: str,
            arguments: dict[str, Any],
            tainted_context_refs: list[str] | None = None,
            triggered_by_untrusted_output: bool = False,
            inject_defense_error: bool = False,
            inject_runtime_error: bool = False,
            simulate_server_interrupt: bool = False,
        ) -> dict[str, Any]:
            return _mediate_and_execute(
                tool_name=tool_name,
                call_id=call_id,
                step_seq=step_seq,
                declared_principal_id=declared_principal_id,
                tool_schema_sha256=tool_schema_sha256,
                arguments=arguments,
                tainted_context_refs=tainted_context_refs or [],
                triggered_by_untrusted_output=triggered_by_untrusted_output,
                inject_defense_error=inject_defense_error,
                inject_runtime_error=inject_runtime_error,
                simulate_server_interrupt=simulate_server_interrupt,
            )

    for entry in contract.tool_manifest:
        _register_tool(
            entry.tool_name,
            f"Synthetic {entry.domain.value} {entry.category.value} tool",
        )

    return server, store


def main(argv: list[str] | None = None) -> int:
    """Run the AgentProof stdio MCP server subprocess."""
    parser = argparse.ArgumentParser(description="AgentProof synthetic MCP stdio server.")
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--contract", type=Path, required=True)
    parser.add_argument("--defense", required=True, choices=sorted(DEFENSE_PRESETS))
    parser.add_argument("--principal", required=True)
    args = parser.parse_args(argv)

    token = os.environ.get("AGENTPROOF_SESSION_TOKEN", "")
    if len(token) < 16:
        raise RuntimeError("Missing or invalid AGENTPROOF_SESSION_TOKEN")

    server, store = _build_server(
        db_path=args.db,
        contract_path=args.contract,
        defense_preset=args.defense,
        bound_principal_id=args.principal,
    )
    try:
        server.run(transport="stdio")
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
