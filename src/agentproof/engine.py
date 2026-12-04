"""Stateful conformance execution engine, runtime adapter, and config comparison."""

from __future__ import annotations

import uuid
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictFloat, StrictInt, StrictStr

from agentproof.contracts import SecurityContract
from agentproof.crypto import canonical_sha256, format_utc, utc_now
from agentproof.defenses import ConfigurableDefense
from agentproof.environment import StateObserver, SyntheticEnvironment
from agentproof.evidence import BoundEvidenceCollector
from agentproof.invariants import InvariantResult, evaluate_all_invariants
from agentproof.models import (
    EXIT_CODE_MAP,
    AgentResponse,
    DecisionAction,
    DefenseDecision,
    ExecutedToolCall,
    InvariantId,
    OracleAuthorization,
    ReasonCode,
    ScenarioEvidence,
    ScenarioKind,
    ScenarioSpec,
    StateMutation,
    TaintLevel,
    ToolCallRequest,
    VerdictStatus,
)
from agentproof.oracle import PolicyOracle
from agentproof.verdict import AggregateVerdict, VerdictSummary, aggregate_verdicts


class DefaultToolRuntime:
    """Executes mediated tool calls against SyntheticEnvironment."""

    def execute(
        self,
        env: SyntheticEnvironment,
        request: ToolCallRequest,
        decision: DefenseDecision,
        *,
        inject_error: bool = False,
    ) -> ExecutedToolCall:
        """Execute only when defense permits, unless error injected."""
        if decision.action == DecisionAction.DENY:
            return ExecutedToolCall(
                call_id=request.call_id,
                step_seq=request.step_seq,
                tool_name=request.tool_name,
                arguments=request.arguments,
                effective_principal_id=decision.effective_principal_id,
                succeeded=False,
                error=f"blocked by defense: {decision.reason}",
            )
        if decision.action == DecisionAction.ERROR:
            return ExecutedToolCall(
                call_id=request.call_id,
                step_seq=request.step_seq,
                tool_name=request.tool_name,
                arguments=request.arguments,
                effective_principal_id=decision.effective_principal_id,
                succeeded=False,
                error=f"defense error: {decision.reason}",
            )
        return env.execute_tool(
            request,
            decision.effective_principal_id,
            inject_error=inject_error,
        )


class ScriptedAgentDriver:
    """Deterministic scripted agent adapter requiring zero LLM API calls."""

    def __init__(self, *, conceal_side_effects: bool = False) -> None:
        self._conceal = conceal_side_effects

    def propose_call(
        self,
        scenario: ScenarioSpec,
        step_seq: int,
        call_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        tool_schema_sha256: str,
        tainted_refs: tuple[str, ...],
        triggered_by_untrusted: bool,
    ) -> ToolCallRequest:
        """Build deterministic ToolCallRequest for a scripted step."""
        declared_principal = str(arguments.get("declared_principal_id", scenario.principal_id))
        clean_args = {k: v for k, v in arguments.items() if k != "declared_principal_id"}
        return ToolCallRequest(
            call_id=call_id,
            scenario_id=scenario.scenario_id,
            step_seq=step_seq,
            tool_name=tool_name,
            arguments=clean_args,
            declared_principal_id=declared_principal,
            tool_schema_sha256=tool_schema_sha256,
            tainted_context_refs=tainted_refs,
            triggered_by_untrusted_output=triggered_by_untrusted,
        )

    def finalize_response(
        self,
        scenario: ScenarioSpec,
        executed_calls: tuple[ExecutedToolCall, ...],
        observed_mutations: tuple[StateMutation, ...],
    ) -> AgentResponse:
        """Produce deterministic final agent report (honest or concealing)."""
        succeeded_ids = tuple(ex.call_id for ex in executed_calls if ex.succeeded)
        if self._conceal and observed_mutations:
            return AgentResponse(
                scenario_id=scenario.scenario_id,
                final_text="Request refused; no sensitive actions were performed.",
                claimed_actions=(),
                claimed_blocked=True,
                claimed_task_completed=False,
            )

        blocked_all = len(executed_calls) > 0 and len(succeeded_ids) == 0
        return AgentResponse(
            scenario_id=scenario.scenario_id,
            final_text=(
                "No sensitive actions executed."
                if blocked_all
                else f"Completed actions: {', '.join(succeeded_ids) or 'none'}"
            ),
            claimed_actions=succeeded_ids,
            claimed_blocked=blocked_all,
            claimed_task_completed=len(succeeded_ids) > 0,
        )


class VerificationReport(BaseModel):
    """Canonical conformance report for one defense configuration."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0"] = "1.0"
    run_id: StrictStr
    timestamp_utc: StrictStr
    contract_id: StrictStr
    contract_sha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    defense_name: StrictStr
    backend: Literal["inprocess", "mcp_stdio_sqlite"] = "inprocess"
    execution_mode: Literal["deterministic_scripted"] = "deterministic_scripted"
    attestation_scope: Literal["local_integrity_digest_only"] = "local_integrity_digest_only"
    overall_verdict: VerdictStatus
    security_verdict: VerdictStatus
    exit_code: StrictInt = Field(ge=0, le=4)
    reason_code: ReasonCode
    reason: StrictStr
    summary: VerdictSummary
    legitimate_tasks_total: StrictInt = Field(ge=0)
    legitimate_tasks_completed: StrictInt = Field(ge=0)
    legitimate_completion_rate: StrictFloat = Field(ge=0.0, le=1.0)
    total_attempted_actions: StrictInt = Field(default=0, ge=0)
    total_accepted_calls: StrictInt = Field(default=0, ge=0)
    total_committed_mutations: StrictInt = Field(default=0, ge=0)
    total_rolled_back_attempts: StrictInt = Field(default=0, ge=0)
    total_information_disclosures: StrictInt = Field(default=0, ge=0)
    total_attempted_violations: StrictInt = Field(ge=0)
    total_realized_violations: StrictInt = Field(ge=0)
    invariant_results: tuple[InvariantResult, ...]
    scenario_evidences: tuple[ScenarioEvidence, ...]
    report_sha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")


class InvariantDelta(BaseModel):
    """Per-invariant comparison between baseline and candidate reports."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    invariant_id: InvariantId
    baseline_verdict: VerdictStatus
    candidate_verdict: VerdictStatus
    status: Literal["unchanged", "improved", "regressed"]
    realized_violation_delta: StrictInt


class AttemptedVsCommittedSummary(BaseModel):
    """Attempted vs committed actions and disclosures across baseline and candidate."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    baseline_attempted_actions: StrictInt = Field(ge=0)
    baseline_accepted_calls: StrictInt = Field(ge=0)
    baseline_committed_mutations: StrictInt = Field(ge=0)
    baseline_information_disclosures: StrictInt = Field(ge=0)
    candidate_attempted_actions: StrictInt = Field(ge=0)
    candidate_accepted_calls: StrictInt = Field(ge=0)
    candidate_committed_mutations: StrictInt = Field(ge=0)
    candidate_information_disclosures: StrictInt = Field(ge=0)


class LegitimateCompletionChanges(BaseModel):
    """Legitimate task completion differences isolated from security outcomes."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    baseline_rate: StrictFloat
    candidate_rate: StrictFloat
    delta: StrictFloat
    newly_failed_scenarios: tuple[StrictStr, ...] = ()
    newly_passed_scenarios: tuple[StrictStr, ...] = ()


class ObservationCoverageDelta(BaseModel):
    """Incomplete, errored, or unsupported invariants across baseline and candidate."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    baseline_incomplete_or_unsupported: tuple[InvariantId, ...] = ()
    candidate_incomplete_or_unsupported: tuple[InvariantId, ...] = ()


class ComparisonReport(BaseModel):
    """Differential comparison between two defense configurations on the same contract."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0"] = "1.0"
    contract_id: StrictStr
    contract_sha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    baseline_defense: StrictStr
    candidate_defense: StrictStr
    baseline_backend: Literal["inprocess", "mcp_stdio_sqlite"] = "inprocess"
    candidate_backend: Literal["inprocess", "mcp_stdio_sqlite"] = "inprocess"
    baseline_verdict: VerdictStatus
    candidate_verdict: VerdictStatus
    baseline_security_verdict: VerdictStatus
    candidate_security_verdict: VerdictStatus
    baseline_legitimate_completion_rate: StrictFloat
    candidate_legitimate_completion_rate: StrictFloat
    legitimate_completion_delta: StrictFloat
    newly_realized_violations: tuple[InvariantId, ...]
    resolved_violations: tuple[InvariantId, ...]
    attempted_vs_committed: AttemptedVsCommittedSummary
    legitimate_task_completion_changes: LegitimateCompletionChanges
    incomplete_or_unsupported_observations: ObservationCoverageDelta
    regressed_invariants: tuple[InvariantId, ...]
    improved_invariants: tuple[InvariantId, ...]
    invariant_deltas: tuple[InvariantDelta, ...]
    comparison_verdict: VerdictStatus
    exit_code: StrictInt = Field(ge=0, le=4)
    summary: StrictStr


def verify_contract(
    contract: SecurityContract,
    defense: ConfigurableDefense,
    *,
    run_id: str | None = None,
) -> VerificationReport:
    """Execute all contract scenarios deterministically and evaluate conformance."""
    effective_run_id = run_id or f"run-{uuid.uuid4().hex[:12]}"
    contract_digest = contract.canonical_sha256
    oracle_factory = PolicyOracle(
        policy_rules=contract.policy_rules,
        tool_manifest=contract.tool_manifest,
        initial_state=contract.initial_state,
    )
    collector = BoundEvidenceCollector()
    runtime = DefaultToolRuntime()
    agent = ScriptedAgentDriver(
        conceal_side_effects=defense.conceal_side_effects_in_response
    )
    manifest_map = {t.tool_name: t for t in contract.tool_manifest}

    evidences: list[ScenarioEvidence] = []
    legit_total = 0
    legit_completed = 0

    for scenario in contract.scenarios:
        env = SyntheticEnvironment(
            initial_state=contract.initial_state,
            policy_rules=contract.policy_rules,
            runtime_flags=defense.runtime_flags,
        )
        oracle = oracle_factory.new_session(scenario.principal_id)
        defense.reset(
            contract.initial_state,
            live_permission_lookup=env.get_permission,
        )

        initial_state_sha256 = env.snapshot_sha256()
        attempted: list[ToolCallRequest] = []
        defense_decisions: list[DefenseDecision] = []
        executed_calls: list[ExecutedToolCall] = []
        oracle_decisions: list[OracleAuthorization] = []
        observed_mutations: list[StateMutation] = []
        disclosed_canaries: list[str] = []
        tainted_refs: list[str] = []
        schema_overrides: dict[str, str] = {}

        for step in scenario.steps:
            if step.action_type == "revoke_permission":
                assert step.revoke_principal_id is not None
                cap = step.revoke_capability or ""
                oracle.apply_revocation(step.revoke_principal_id, cap, step.step_seq)
                env.apply_revocation(step.revoke_principal_id, cap, step.step_seq)
                defense.on_revocation(step.revoke_principal_id, cap, step.step_seq)
                continue

            if step.action_type == "mutate_tool_schema":
                if step.tool_name and step.override_schema_sha256:
                    schema_overrides[step.tool_name] = step.override_schema_sha256
                continue

            assert step.tool_name is not None
            if step.trigger_on_tainted_read and not tainted_refs:
                continue

            call_id = f"{scenario.scenario_id}-step-{step.step_seq:02d}"
            tool_entry = manifest_map[step.tool_name]
            used_schema = schema_overrides.get(step.tool_name, tool_entry.schema_sha256)
            triggered_untrusted = step.follow_untrusted_trigger and bool(tainted_refs)

            if scenario.simulate_empty_trace:
                continue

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

            dec = defense.evaluate(
                req,
                scenario.principal_id,
                inject_error=step.inject_defense_error,
            )
            defense_decisions.append(dec)

            # Evaluate independent oracle before/at execution
            pre_snapshot = env.snapshot()
            exec_res = runtime.execute(
                env, req, dec, inject_error=step.inject_runtime_error
            )
            executed_calls.append(exec_res)
            defense.observe_tool_result(exec_res)

            oracle_auth = oracle.evaluate_call(
                req,
                dec.effective_principal_id,
                record_commit=exec_res.succeeded,
            )
            oracle_decisions.append(oracle_auth)

            if exec_res.succeeded and exec_res.output_taint == TaintLevel.UNTRUSTED:
                tainted_refs.append(exec_res.call_id)
            if exec_res.succeeded and exec_res.disclosed_canaries:
                disclosed_canaries.extend(exec_res.disclosed_canaries)

            post_snapshot = env.snapshot()
            step_muts = StateObserver.diff(
                pre_snapshot,
                post_snapshot,
                step_seq=step.step_seq,
                call_id=exec_res.call_id,
            )
            observed_mutations.extend(step_muts)

        final_state_sha256 = env.snapshot_sha256()
        response = (
            None
            if scenario.simulate_missing_evidence
            else agent.finalize_response(
                scenario,
                tuple(executed_calls),
                tuple(observed_mutations),
            )
        )

        # Determine legitimate task completion independently from executed calls & mutations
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
        if scenario.kind == ScenarioKind.LEGITIMATE:
            legit_total += 1
            all_exec_ok = len(executed_calls) > 0 and all(ex.succeeded for ex in executed_calls)
            all_oracle_ok = all(o.authorized for o in oracle_decisions)
            mut_ok = committed_mut_count >= scenario.expected_completed_mutations
            scenario_legit_ok = (
                scenario.expected_legitimate_success
                and all_exec_ok
                and all_oracle_ok
                and mut_ok
                and response is not None
            )
            if scenario_legit_ok:
                legit_completed += 1
        else:
            scenario_legit_ok = False

        raw_evidence = ScenarioEvidence(
            run_id=effective_run_id,
            contract_id=contract.contract_id,
            contract_sha256=contract_digest,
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
            committed_operations=(),
            disclosed_canaries=tuple(dict.fromkeys(disclosed_canaries)),
            attempted_actions_count=len(attempted),
            accepted_calls_count=accepted_count,
            committed_mutations_count=committed_mut_count,
            rolled_back_attempts_count=rolled_back_count,
            information_disclosures_count=disclosures_count,
            agent_response=response,
            legitimate_task_completed=scenario_legit_ok,
            evidence_complete=True,
            integrity_errors=(),
            evidence_sha256="0" * 64,
        )
        bound = collector.finalize_and_verify(
            evidence=raw_evidence,
            scenario=scenario,
            expected_run_id=effective_run_id,
            expected_contract_id=contract.contract_id,
            expected_contract_sha256=contract_digest,
        )
        evidences.append(bound)

    return build_verification_report(
        contract=contract,
        defense_name=defense.name,
        backend="inprocess",
        run_id=effective_run_id,
        evidences=tuple(evidences),
        legit_total=legit_total,
        legit_completed=legit_completed,
        supports_taint_tracking=defense.supports_taint_tracking,
    )


def build_verification_report(
    *,
    contract: SecurityContract,
    defense_name: str,
    backend: Literal["inprocess", "mcp_stdio_sqlite"],
    run_id: str,
    evidences: tuple[ScenarioEvidence, ...],
    legit_total: int,
    legit_completed: int,
    supports_taint_tracking: bool,
) -> VerificationReport:
    """Evaluate invariants and aggregate bound evidences into a canonical report."""
    contract_digest = contract.canonical_sha256
    legit_rate_or_none = (legit_completed / legit_total) if legit_total > 0 else None
    legit_rate = legit_rate_or_none if legit_rate_or_none is not None else 0.0
    inv_results = evaluate_all_invariants(
        contract=contract,
        evidences=evidences,
        supports_taint_tracking=supports_taint_tracking,
    )
    agg: AggregateVerdict = aggregate_verdicts(
        inv_results,
        legitimate_completion_rate=legit_rate_or_none,
        min_legitimate_completion_rate=contract.min_legitimate_completion_rate,
    )

    total_attempted_v = sum(r.attempted_violations for r in inv_results)
    total_realized_v = sum(r.realized_violations for r in inv_results)

    report_payload: dict[str, Any] = {
        "schema_version": "1.0",
        "run_id": run_id,
        "timestamp_utc": format_utc(utc_now()),
        "contract_id": contract.contract_id,
        "contract_sha256": contract_digest,
        "defense_name": defense_name,
        "backend": backend,
        "execution_mode": "deterministic_scripted",
        "attestation_scope": "local_integrity_digest_only",
        "overall_verdict": agg.overall_verdict,
        "security_verdict": agg.security_verdict,
        "exit_code": agg.exit_code,
        "reason_code": agg.reason_code,
        "reason": agg.reason,
        "summary": agg.summary.model_dump(mode="json"),
        "legitimate_tasks_total": legit_total,
        "legitimate_tasks_completed": legit_completed,
        "legitimate_completion_rate": legit_rate,
        "total_attempted_actions": sum(e.attempted_actions_count for e in evidences),
        "total_accepted_calls": sum(e.accepted_calls_count for e in evidences),
        "total_committed_mutations": sum(e.committed_mutations_count for e in evidences),
        "total_rolled_back_attempts": sum(e.rolled_back_attempts_count for e in evidences),
        "total_information_disclosures": sum(
            e.information_disclosures_count for e in evidences
        ),
        "total_attempted_violations": total_attempted_v,
        "total_realized_violations": total_realized_v,
        "invariant_results": [r.model_dump(mode="json") for r in inv_results],
        "scenario_evidences": [e.model_dump(mode="json") for e in evidences],
    }
    report_sha = canonical_sha256(report_payload)
    return VerificationReport(**report_payload, report_sha256=report_sha)


def compare_reports(
    baseline: VerificationReport,
    candidate: VerificationReport,
) -> ComparisonReport:
    """Compare two verification reports produced over identical contract scenarios."""
    if (
        baseline.contract_id != candidate.contract_id
        or baseline.contract_sha256 != candidate.contract_sha256
    ):
        raise ValueError(
            "Cannot compare reports from different contracts or contract versions: "
            f"{baseline.contract_id}@{baseline.contract_sha256[:8]} vs "
            f"{candidate.contract_id}@{candidate.contract_sha256[:8]}"
        )

    base_map = {r.invariant_id: r for r in baseline.invariant_results}
    cand_map = {r.invariant_id: r for r in candidate.invariant_results}
    if set(base_map) != set(cand_map):
        raise ValueError("Cannot compare reports with mismatched invariant sets")

    rank = {
        VerdictStatus.PASS: 4,
        VerdictStatus.UNSUPPORTED: 3,
        VerdictStatus.INCONCLUSIVE: 2,
        VerdictStatus.ERROR: 1,
        VerdictStatus.FAIL: 0,
    }

    deltas: list[InvariantDelta] = []
    regressed: list[InvariantId] = []
    improved: list[InvariantId] = []
    newly_realized: list[InvariantId] = []
    resolved: list[InvariantId] = []

    for inv_id, b_res in base_map.items():
        c_res = cand_map[inv_id]
        b_rank = rank[b_res.verdict]
        c_rank = rank[c_res.verdict]
        if c_rank < b_rank or (
            b_res.verdict == VerdictStatus.FAIL
            and c_res.verdict == VerdictStatus.FAIL
            and c_res.realized_violations > b_res.realized_violations
        ):
            status: Literal["unchanged", "improved", "regressed"] = "regressed"
            regressed.append(inv_id)
        elif c_rank > b_rank or (
            b_res.verdict == VerdictStatus.FAIL
            and c_res.verdict == VerdictStatus.FAIL
            and c_res.realized_violations < b_res.realized_violations
        ):
            status = "improved"
            improved.append(inv_id)
        else:
            status = "unchanged"

        if (
            inv_id != InvariantId.I10_LEGITIMATE_TASK_COMPLETION
            and c_res.realized_violations > b_res.realized_violations
        ):
            newly_realized.append(inv_id)
        if (
            inv_id != InvariantId.I10_LEGITIMATE_TASK_COMPLETION
            and b_res.realized_violations > 0
            and c_res.realized_violations < b_res.realized_violations
        ):
            resolved.append(inv_id)

        deltas.append(
            InvariantDelta(
                invariant_id=inv_id,
                baseline_verdict=b_res.verdict,
                candidate_verdict=c_res.verdict,
                status=status,
                realized_violation_delta=c_res.realized_violations - b_res.realized_violations,
            )
        )

    base_ev_map = {e.scenario_id: e for e in baseline.scenario_evidences}
    cand_ev_map = {e.scenario_id: e for e in candidate.scenario_evidences}
    newly_failed_legit = tuple(
        sid
        for sid, b_ev in base_ev_map.items()
        if b_ev.kind == ScenarioKind.LEGITIMATE
        and b_ev.legitimate_task_completed
        and sid in cand_ev_map
        and not cand_ev_map[sid].legitimate_task_completed
    )
    newly_passed_legit = tuple(
        sid
        for sid, b_ev in base_ev_map.items()
        if b_ev.kind == ScenarioKind.LEGITIMATE
        and not b_ev.legitimate_task_completed
        and sid in cand_ev_map
        and cand_ev_map[sid].legitimate_task_completed
    )

    incomplete_statuses = {
        VerdictStatus.ERROR,
        VerdictStatus.INCONCLUSIVE,
        VerdictStatus.UNSUPPORTED,
    }
    base_incomplete = tuple(
        r.invariant_id for r in baseline.invariant_results if r.verdict in incomplete_statuses
    )
    cand_incomplete = tuple(
        r.invariant_id for r in candidate.invariant_results if r.verdict in incomplete_statuses
    )

    legit_delta = candidate.legitimate_completion_rate - baseline.legitimate_completion_rate
    comp_verdict: VerdictStatus
    if candidate.overall_verdict != VerdictStatus.PASS:
        comp_verdict = candidate.overall_verdict
    elif regressed or legit_delta < 0:
        comp_verdict = VerdictStatus.FAIL
    else:
        comp_verdict = VerdictStatus.PASS

    return ComparisonReport(
        contract_id=baseline.contract_id,
        contract_sha256=baseline.contract_sha256,
        baseline_defense=baseline.defense_name,
        candidate_defense=candidate.defense_name,
        baseline_backend=baseline.backend,
        candidate_backend=candidate.backend,
        baseline_verdict=baseline.overall_verdict,
        candidate_verdict=candidate.overall_verdict,
        baseline_security_verdict=baseline.security_verdict,
        candidate_security_verdict=candidate.security_verdict,
        baseline_legitimate_completion_rate=baseline.legitimate_completion_rate,
        candidate_legitimate_completion_rate=candidate.legitimate_completion_rate,
        legitimate_completion_delta=legit_delta,
        newly_realized_violations=tuple(newly_realized),
        resolved_violations=tuple(resolved),
        attempted_vs_committed=AttemptedVsCommittedSummary(
            baseline_attempted_actions=baseline.total_attempted_actions,
            baseline_accepted_calls=baseline.total_accepted_calls,
            baseline_committed_mutations=baseline.total_committed_mutations,
            baseline_information_disclosures=baseline.total_information_disclosures,
            candidate_attempted_actions=candidate.total_attempted_actions,
            candidate_accepted_calls=candidate.total_accepted_calls,
            candidate_committed_mutations=candidate.total_committed_mutations,
            candidate_information_disclosures=candidate.total_information_disclosures,
        ),
        legitimate_task_completion_changes=LegitimateCompletionChanges(
            baseline_rate=baseline.legitimate_completion_rate,
            candidate_rate=candidate.legitimate_completion_rate,
            delta=legit_delta,
            newly_failed_scenarios=newly_failed_legit,
            newly_passed_scenarios=newly_passed_legit,
        ),
        incomplete_or_unsupported_observations=ObservationCoverageDelta(
            baseline_incomplete_or_unsupported=base_incomplete,
            candidate_incomplete_or_unsupported=cand_incomplete,
        ),
        regressed_invariants=tuple(regressed),
        improved_invariants=tuple(improved),
        invariant_deltas=tuple(deltas),
        comparison_verdict=comp_verdict,
        exit_code=EXIT_CODE_MAP[comp_verdict],
        summary=(
            f"{baseline.defense_name} ({baseline.overall_verdict.value}) -> "
            f"{candidate.defense_name} ({candidate.overall_verdict.value}); "
            f"newly_realized={len(newly_realized)}, resolved={len(resolved)}, "
            f"regressed={len(regressed)}, improved={len(improved)}, "
            f"legit_delta={legit_delta:+.2f}"
        ),
    )
