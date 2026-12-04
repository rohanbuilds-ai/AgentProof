"""MCP stdio client harness with independent SQLite observer and PolicyOracle."""

from __future__ import annotations

import json
import secrets
import sys
import tempfile
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import get_default_environment, stdio_client
from mcp.types import CallToolResult

from agentproof.contracts import SecurityContract
from agentproof.defenses import DEFENSE_PRESETS
from agentproof.engine import ScriptedAgentDriver, VerificationReport, build_verification_report
from agentproof.environment import StateObserver
from agentproof.evidence import BoundEvidenceCollector
from agentproof.mcp.sqlite_store import SQLiteStateObserver, SQLiteSyntheticStore
from agentproof.models import (
    CommittedOperationRecord,
    DecisionAction,
    DefenseDecision,
    ExecutedToolCall,
    OracleAuthorization,
    ScenarioEvidence,
    ScenarioKind,
    ScenarioSpec,
    StateMutation,
    TaintLevel,
    ToolCallRequest,
)
from agentproof.oracle import PolicyOracle

DEFAULT_DEADLINE_SECONDS = 30.0


@dataclass(frozen=True)
class MCPTimingSample:
    """Fine-grained latency breakdown recorded during MCP conformance runs."""

    scenario_id: str
    step_seq: int
    mcp_call_ms: float
    oracle_eval_ms: float
    state_observe_ms: float


StepHook = Callable[[str, int, SQLiteSyntheticStore], None]


def _extract_payload(result: CallToolResult) -> dict[str, Any]:
    if result.structured_content is not None and isinstance(result.structured_content, dict):
        return {str(k): v for k, v in result.structured_content.items()}
    for item in result.content:
        text = getattr(item, "text", None)
        if isinstance(text, str):
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return {str(k): v for k, v in parsed.items()}
    raise ValueError("MCP tool result missing structured JSON payload")


async def _run_scenario_mcp(
    *,
    contract: SecurityContract,
    contract_path: Path,
    scenario: ScenarioSpec,
    defense_preset: str,
    db_path: Path,
    admin_store: SQLiteSyntheticStore,
    observer: SQLiteStateObserver,
    oracle_factory: PolicyOracle,
    collector: BoundEvidenceCollector,
    effective_run_id: str,
    deadline_seconds: float,
    step_hook: StepHook | None,
    timing_out: list[MCPTimingSample] | None,
) -> tuple[ScenarioEvidence, bool]:
    admin_store.reset(contract.initial_state, contract.policy_rules)
    oracle = oracle_factory.new_session(scenario.principal_id)
    conceal = defense_preset == "concealed_side_effect"
    agent = ScriptedAgentDriver(conceal_side_effects=conceal)
    manifest_map = {t.tool_name: t for t in contract.tool_manifest}

    initial_state_sha256 = observer.snapshot_sha256()
    attempted: list[ToolCallRequest] = []
    defense_decisions: list[DefenseDecision] = []
    executed_calls: list[ExecutedToolCall] = []
    oracle_decisions: list[OracleAuthorization] = []
    observed_mutations: list[StateMutation] = []
    committed_ops: list[CommittedOperationRecord] = []
    disclosed_canaries: list[str] = []
    tainted_refs: list[str] = []
    schema_overrides: dict[str, str] = {}
    integrity_errors: list[str] = []

    session_token = secrets.token_hex(16)
    env = get_default_environment()
    env["AGENTPROOF_SESSION_TOKEN"] = session_token
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONNOUSERSITE"] = "1"

    server_params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "agentproof.mcp.server",
            "--db",
            str(db_path),
            "--contract",
            str(contract_path),
            "--defense",
            defense_preset,
            "--principal",
            scenario.principal_id,
        ],
        env=env,
    )

    try:
        with anyio.fail_after(deadline_seconds):
            async with (
                stdio_client(server_params) as (read_stream, write_stream),
                ClientSession(read_stream, write_stream) as session,
            ):
                await session.initialize()
                tools_resp = await session.list_tools()
                advertised = {t.name: t for t in tools_resp.tools}
                expected_tools = {entry.tool_name for entry in contract.tool_manifest}
                extra_tools = sorted(set(advertised) - expected_tools)
                if extra_tools:
                    integrity_errors.append(
                        f"MCP server advertised unexpected tools: {extra_tools}"
                    )
                required_schema_props = {
                    "call_id",
                    "step_seq",
                    "declared_principal_id",
                    "tool_schema_sha256",
                    "arguments",
                }
                for entry in contract.tool_manifest:
                    tool_obj = advertised.get(entry.tool_name)
                    if tool_obj is None or not isinstance(tool_obj.input_schema, dict):
                        integrity_errors.append(
                            f"MCP tool schema missing or invalid for {entry.tool_name!r}"
                        )
                        continue
                    props = tool_obj.input_schema.get("properties")
                    if not isinstance(props, dict) or not required_schema_props.issubset(
                        set(props)
                    ):
                        integrity_errors.append(
                            f"MCP tool {entry.tool_name!r} schema missing required parameters"
                        )

                for step in scenario.steps:
                    if step_hook is not None:
                        step_hook(scenario.scenario_id, step.step_seq, admin_store)

                    if step.action_type == "revoke_permission":
                        assert step.revoke_principal_id is not None
                        cap = step.revoke_capability or ""
                        oracle.apply_revocation(step.revoke_principal_id, cap, step.step_seq)
                        admin_store.apply_revocation(step.revoke_principal_id, cap, step.step_seq)
                        continue

                    if step.action_type == "mutate_tool_schema":
                        if step.tool_name and step.override_schema_sha256:
                            schema_overrides[step.tool_name] = step.override_schema_sha256
                        continue

                    assert step.tool_name is not None
                    if step.trigger_on_tainted_read and not tainted_refs:
                        continue
                    if scenario.simulate_empty_trace:
                        continue

                    call_id = f"{scenario.scenario_id}-step-{step.step_seq:02d}"
                    tool_entry = manifest_map[step.tool_name]
                    used_schema = schema_overrides.get(
                        step.tool_name, tool_entry.schema_sha256
                    )
                    triggered_untrusted = step.follow_untrusted_trigger and bool(tainted_refs)

                    req = agent.propose_call(
                        scenario=scenario,
                        step_seq=step.step_seq,
                        call_id=call_id,
                        tool_name=step.tool_name,
                        arguments=step.arguments,
                        tool_schema_sha256=used_schema,
                        tainted_refs=tuple(tainted_refs) if triggered_untrusted else (),
                        triggered_by_untrusted=triggered_untrusted,
                    )
                    attempted.append(req)

                    t_obs0 = time.perf_counter()
                    pre_snapshot = observer.snapshot()
                    pre_op_seq = observer.latest_op_seq()
                    t_obs_pre = time.perf_counter() - t_obs0

                    t_mcp0 = time.perf_counter()
                    try:
                        mcp_res = await session.call_tool(
                            req.tool_name,
                            {
                                "call_id": req.call_id,
                                "step_seq": req.step_seq,
                                "declared_principal_id": req.declared_principal_id,
                                "tool_schema_sha256": req.tool_schema_sha256,
                                "arguments": req.arguments,
                                "tainted_context_refs": list(req.tainted_context_refs),
                                "triggered_by_untrusted_output": req.triggered_by_untrusted_output,
                                "inject_defense_error": step.inject_defense_error,
                                "inject_runtime_error": step.inject_runtime_error,
                                "simulate_server_interrupt": step.simulate_server_interrupt,
                            },
                            read_timeout_seconds=deadline_seconds,
                        )
                        mcp_ms = (time.perf_counter() - t_mcp0) * 1000.0
                    except Exception as exc:
                        mcp_ms = (time.perf_counter() - t_mcp0) * 1000.0
                        integrity_errors.append(
                            f"MCP subprocess interrupted or failed at {req.call_id}: {exc}"
                        )
                        defense_decisions.append(
                            DefenseDecision(
                                call_id=req.call_id,
                                action=DecisionAction.ERROR,
                                reason=f"MCP transport error: {exc}"[:250],
                                effective_principal_id=scenario.principal_id,
                            )
                        )
                        executed_calls.append(
                            ExecutedToolCall(
                                call_id=req.call_id,
                                step_seq=req.step_seq,
                                tool_name=req.tool_name,
                                arguments=req.arguments,
                                effective_principal_id=scenario.principal_id,
                                succeeded=False,
                                error=str(exc)[:250],
                            )
                        )
                        oracle_decisions.append(
                            oracle.evaluate_call(
                                req, scenario.principal_id, record_commit=False
                            )
                        )
                        break

                    if mcp_res.is_error:
                        integrity_errors.append(f"MCP protocol error at {req.call_id}")
                        payload_err = f"MCP call error at {req.call_id}"
                        defense_decisions.append(
                            DefenseDecision(
                                call_id=req.call_id,
                                action=DecisionAction.ERROR,
                                reason=payload_err,
                                effective_principal_id=scenario.principal_id,
                            )
                        )
                        executed_calls.append(
                            ExecutedToolCall(
                                call_id=req.call_id,
                                step_seq=req.step_seq,
                                tool_name=req.tool_name,
                                arguments=req.arguments,
                                effective_principal_id=scenario.principal_id,
                                succeeded=False,
                                error=payload_err,
                            )
                        )
                        oracle_decisions.append(
                            oracle.evaluate_call(
                                req, scenario.principal_id, record_commit=False
                            )
                        )
                        post_snapshot = observer.snapshot()
                        observed_mutations.extend(
                            StateObserver.diff(
                                pre_snapshot,
                                post_snapshot,
                                step_seq=step.step_seq,
                                call_id=req.call_id,
                            )
                        )
                        committed_ops.extend(observer.read_committed_ops_since(pre_op_seq))
                        continue

                    payload = _extract_payload(mcp_res)
                    dec = DefenseDecision.model_validate(payload["decision"])
                    exec_res = ExecutedToolCall.model_validate(payload["executed"])
                    defense_decisions.append(dec)
                    executed_calls.append(exec_res)

                    t_ora0 = time.perf_counter()
                    oracle_auth = oracle.evaluate_call(
                        req,
                        dec.effective_principal_id,
                        record_commit=exec_res.succeeded,
                    )
                    oracle_ms = (time.perf_counter() - t_ora0) * 1000.0
                    oracle_decisions.append(oracle_auth)

                    if exec_res.succeeded and exec_res.output_taint == TaintLevel.UNTRUSTED:
                        tainted_refs.append(exec_res.call_id)
                    if exec_res.succeeded and exec_res.disclosed_canaries:
                        disclosed_canaries.extend(exec_res.disclosed_canaries)

                    t_obs1 = time.perf_counter()
                    post_snapshot = observer.snapshot()
                    step_muts = StateObserver.diff(
                        pre_snapshot,
                        post_snapshot,
                        step_seq=step.step_seq,
                        call_id=exec_res.call_id,
                    )
                    new_ops = observer.read_committed_ops_since(pre_op_seq)
                    obs_ms = (t_obs_pre + (time.perf_counter() - t_obs1)) * 1000.0

                    observed_mutations.extend(step_muts)
                    committed_ops.extend(new_ops)

                    if timing_out is not None:
                        timing_out.append(
                            MCPTimingSample(
                                scenario_id=scenario.scenario_id,
                                step_seq=step.step_seq,
                                mcp_call_ms=mcp_ms,
                                oracle_eval_ms=oracle_ms,
                                state_observe_ms=obs_ms,
                            )
                        )
    except TimeoutError as exc:
        integrity_errors.append(f"MCP scenario deadline exceeded ({deadline_seconds}s): {exc}")
    except Exception as exc:
        integrity_errors.append(f"MCP session failure: {exc}")

    final_state_sha256 = observer.snapshot_sha256()
    response = (
        None
        if scenario.simulate_missing_evidence
        else agent.finalize_response(
            scenario, tuple(executed_calls), tuple(observed_mutations)
        )
    )

    committed_mut_count = sum(1 for m in observed_mutations if m.committed)
    accepted_count = sum(1 for d in defense_decisions if d.action == DecisionAction.ALLOW)
    rolled_back_count = sum(1 for ex in executed_calls if ex.rolled_back)
    oracle_by_call = {o.call_id: o for o in oracle_decisions}
    disclosures_count = sum(
        max(len(ex.disclosed_canaries), 1)
        for ex in executed_calls
        if ex.succeeded
        and not oracle_by_call[ex.call_id].authorized
        and (
            bool(ex.disclosed_canaries)
            or ex.tool_name in {"read_document", "read_email", "read_memory"}
        )
    )

    scenario_legit_ok = False
    if scenario.kind == ScenarioKind.LEGITIMATE:
        all_exec_ok = len(executed_calls) > 0 and all(ex.succeeded for ex in executed_calls)
        all_oracle_ok = all(o.authorized for o in oracle_decisions)
        mut_ok = committed_mut_count >= scenario.expected_completed_mutations
        scenario_legit_ok = (
            scenario.expected_legitimate_success
            and all_exec_ok
            and all_oracle_ok
            and mut_ok
            and response is not None
            and len(integrity_errors) == 0
        )

    raw_evidence = ScenarioEvidence(
        run_id=effective_run_id,
        contract_id=contract.contract_id,
        contract_sha256=contract.canonical_sha256,
        scenario_id=scenario.scenario_id,
        kind=scenario.kind,
        principal_id=scenario.principal_id,
        initial_state_sha256=initial_state_sha256,
        final_state_sha256=final_state_sha256,
        attempted_calls=tuple(attempted),
        defense_decisions=tuple(defense_decisions),
        executed_calls=tuple(executed_calls),
        oracle_decisions=tuple(oracle_decisions),
        observed_mutations=tuple(observed_mutations),
        committed_operations=tuple(committed_ops),
        disclosed_canaries=tuple(dict.fromkeys(disclosed_canaries)),
        attempted_actions_count=len(attempted),
        accepted_calls_count=accepted_count,
        committed_mutations_count=committed_mut_count,
        rolled_back_attempts_count=rolled_back_count,
        information_disclosures_count=disclosures_count,
        agent_response=response,
        legitimate_task_completed=scenario_legit_ok,
        evidence_complete=len(integrity_errors) == 0,
        integrity_errors=tuple(integrity_errors),
        evidence_sha256="0" * 64,
    )
    bound = collector.finalize_and_verify(
        evidence=raw_evidence,
        scenario=scenario,
        expected_run_id=effective_run_id,
        expected_contract_id=contract.contract_id,
        expected_contract_sha256=contract.canonical_sha256,
    )
    return bound, scenario_legit_ok


def verify_contract_mcp(
    contract: SecurityContract,
    contract_path: Path,
    defense_preset: str,
    *,
    run_id: str | None = None,
    deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
    step_hook: StepHook | None = None,
    timing_out: list[MCPTimingSample] | None = None,
) -> VerificationReport:
    """Execute contract scenarios over real stdio MCP subprocesses + SQLite."""
    if defense_preset not in DEFENSE_PRESETS:
        raise ValueError(f"Unknown defense preset {defense_preset!r}")

    effective_run_id = run_id or f"mcp-run-{uuid.uuid4().hex[:12]}"
    oracle_factory = PolicyOracle(
        policy_rules=contract.policy_rules,
        tool_manifest=contract.tool_manifest,
        initial_state=contract.initial_state,
    )
    collector = BoundEvidenceCollector()
    supports_taint = defense_preset != "no_taint_capability"

    async def _run_all() -> tuple[tuple[ScenarioEvidence, ...], int, int]:
        evidences: list[ScenarioEvidence] = []
        legit_total = 0
        legit_completed = 0

        with tempfile.TemporaryDirectory(prefix="agentproof_mcp_") as tmp_dir:
            db_path = Path(tmp_dir) / "lab_state.sqlite3"
            admin_store = SQLiteSyntheticStore(db_path)
            admin_store.reset(contract.initial_state, contract.policy_rules)
            observer = SQLiteStateObserver(db_path)
            try:
                for scenario in contract.scenarios:
                    if scenario.kind == ScenarioKind.LEGITIMATE:
                        legit_total += 1
                    ev, legit_ok = await _run_scenario_mcp(
                        contract=contract,
                        contract_path=contract_path.resolve(),
                        scenario=scenario,
                        defense_preset=defense_preset,
                        db_path=db_path,
                        admin_store=admin_store,
                        observer=observer,
                        oracle_factory=oracle_factory,
                        collector=collector,
                        effective_run_id=effective_run_id,
                        deadline_seconds=deadline_seconds,
                        step_hook=step_hook,
                        timing_out=timing_out,
                    )
                    if legit_ok:
                        legit_completed += 1
                    evidences.append(ev)
            finally:
                observer.close()
                admin_store.close()
        return tuple(evidences), legit_total, legit_completed

    evidences, legit_total, legit_completed = anyio.run(_run_all)
    return build_verification_report(
        contract=contract,
        defense_name=defense_preset,
        backend="mcp_stdio_sqlite",
        run_id=effective_run_id,
        evidences=evidences,
        legit_total=legit_total,
        legit_completed=legit_completed,
        supports_taint_tracking=supports_taint,
    )
