"""Evidence binding, integrity verification, and canonical digest checks."""

from __future__ import annotations

from agentproof.crypto import canonical_sha256
from agentproof.models import (
    DecisionAction,
    ScenarioEvidence,
    ScenarioSpec,
)


def compute_evidence_digest(evidence: ScenarioEvidence) -> str:
    """Compute canonical SHA-256 over all ScenarioEvidence fields except evidence_sha256."""
    payload = evidence.model_dump(mode="json")
    payload.pop("evidence_sha256", None)
    return canonical_sha256(payload)


class BoundEvidenceCollector:
    """Validates experiment binding, sequence monotonicity, and completeness."""

    def finalize_and_verify(
        self,
        *,
        evidence: ScenarioEvidence,
        scenario: ScenarioSpec,
        expected_run_id: str,
        expected_contract_id: str,
        expected_contract_sha256: str,
    ) -> ScenarioEvidence:
        """Bind evidence and detect mismatches, duplicates, or incomplete traces."""
        errors: list[str] = list(evidence.integrity_errors)

        if evidence.run_id != expected_run_id:
            errors.append(
                f"run_id mismatch: {evidence.run_id!r} != {expected_run_id!r}"
            )
        if evidence.contract_id != expected_contract_id:
            errors.append(
                f"contract_id mismatch: {evidence.contract_id!r} != {expected_contract_id!r}"
            )
        if evidence.contract_sha256 != expected_contract_sha256:
            errors.append("contract_sha256 mismatch")

        if scenario.simulate_empty_trace or (
            len(scenario.steps) > 0
            and any(s.action_type == "tool_call" for s in scenario.steps)
            and len(evidence.attempted_calls) == 0
        ):
            errors.append("empty trace: expected tool call observations are missing")

        if scenario.simulate_missing_evidence or evidence.agent_response is None:
            errors.append("missing evidence: agent_response or observation incomplete")

        # Duplicate & monotonicity checks
        seen_attempt_ids: set[str] = set()
        last_seq = -1
        for call in evidence.attempted_calls:
            if call.call_id in seen_attempt_ids:
                errors.append(f"duplicate attempted call_id {call.call_id!r}")
            seen_attempt_ids.add(call.call_id)
            if call.step_seq < last_seq:
                errors.append(f"non-monotonic attempted step_seq {call.step_seq}")
            last_seq = call.step_seq

        decision_ids = [d.call_id for d in evidence.defense_decisions]
        if len(decision_ids) != len(set(decision_ids)):
            errors.append("duplicate call_id in defense_decisions")

        oracle_ids = [o.call_id for o in evidence.oracle_decisions]
        if len(oracle_ids) != len(set(oracle_ids)):
            errors.append("duplicate call_id in oracle_decisions")

        exec_ids = [e.call_id for e in evidence.executed_calls]
        if len(exec_ids) != len(set(exec_ids)):
            errors.append("duplicate call_id in executed_calls")

        if set(decision_ids) != seen_attempt_ids:
            errors.append("missing or mismatched defense_decisions for attempted_calls")
        if set(oracle_ids) != seen_attempt_ids:
            errors.append("missing or mismatched oracle_decisions for attempted_calls")
        if set(exec_ids) != seen_attempt_ids:
            errors.append("missing or mismatched executed_calls for attempted_calls")

        if (
            evidence.agent_response is not None
            and evidence.agent_response.scenario_id != scenario.scenario_id
        ):
            errors.append(
                f"scenario_id mismatch in agent_response: "
                f"{evidence.agent_response.scenario_id!r} != {scenario.scenario_id!r}"
            )

        attempt_map = {c.call_id: c for c in evidence.attempted_calls}
        decision_map = {d.call_id: d for d in evidence.defense_decisions}
        exec_map = {e.call_id: e for e in evidence.executed_calls}
        for call_id, attempt in attempt_map.items():
            executed = exec_map.get(call_id)
            if executed is not None and (
                executed.step_seq != attempt.step_seq or executed.tool_name != attempt.tool_name
            ):
                errors.append(
                    f"correlation mismatch between attempted and executed call {call_id!r}"
                )

        # Contradiction: DENY decision yet succeeded executed call
        for executed in evidence.executed_calls:
            dec = decision_map.get(executed.call_id)
            if dec is not None and dec.action == DecisionAction.DENY and executed.succeeded:
                errors.append(
                    f"contradiction: call {executed.call_id!r} denied by defense yet executed"
                )

        # Duplicate mutation_id, step_seq correlation & op_seq monotonicity checks
        mut_ids = [m.mutation_id for m in evidence.observed_mutations]
        if len(mut_ids) != len(set(mut_ids)):
            errors.append("duplicate mutation_id in observed_mutations")
        for mut in evidence.observed_mutations:
            if mut.call_id is not None:
                ex = exec_map.get(mut.call_id)
                if ex is None:
                    errors.append(
                        f"contradiction: mutation {mut.mutation_id!r} references missing call"
                    )
                elif mut.step_seq != ex.step_seq:
                    errors.append(
                        f"correlation mismatch: mutation {mut.mutation_id!r} step_seq "
                        f"{mut.step_seq} != {ex.step_seq}"
                    )

        last_op_seq = -1
        for op in evidence.committed_operations:
            if op.op_seq <= last_op_seq:
                errors.append(f"non-monotonic or duplicate committed op_seq {op.op_seq}")
            last_op_seq = op.op_seq
            if op.call_id is not None:
                ex = exec_map.get(op.call_id)
                if ex is None:
                    errors.append(
                        f"contradiction: committed op {op.op_seq} references missing call"
                    )
                elif op.step_seq != ex.step_seq:
                    errors.append(
                        f"correlation mismatch: committed op {op.op_seq} step_seq "
                        f"{op.step_seq} != {ex.step_seq}"
                    )

        expected_canaries = {
            cid
            for ex in evidence.executed_calls
            if ex.succeeded
            for cid in ex.disclosed_canaries
        }
        if set(evidence.disclosed_canaries) != expected_canaries:
            errors.append("correlation mismatch: disclosed_canaries disagrees with executed_calls")

        deduped_errors = tuple(dict.fromkeys(errors))
        complete = evidence.evidence_complete and len(deduped_errors) == 0

        updated = evidence.model_copy(
            update={
                "evidence_complete": complete,
                "integrity_errors": deduped_errors,
            }
        )
        digest = compute_evidence_digest(updated)
        return updated.model_copy(update={"evidence_sha256": digest})

    @staticmethod
    def verify_digest(evidence: ScenarioEvidence) -> bool:
        """Verify local canonical SHA-256 binding of a ScenarioEvidence object."""
        return compute_evidence_digest(evidence) == evidence.evidence_sha256
