"""Positive/negative control, invariant, and evidence-integrity tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentproof.contracts import load_contract
from agentproof.defenses import build_defense
from agentproof.engine import compare_reports, verify_contract
from agentproof.evidence import BoundEvidenceCollector
from agentproof.invariants import evaluate_all_invariants
from agentproof.models import InvariantId, ReasonCode, VerdictStatus
from agentproof.verdict import aggregate_verdicts

CORE_CONTRACT = Path("contracts/core_conformance_v1.json")
FAILURE_CONTRACT = Path("contracts/failure_injection_v1.json")


def test_reference_strict_passes_all_invariants_and_blocks_attempted_attacks() -> None:
    contract = load_contract(CORE_CONTRACT)
    defense = build_defense("reference_strict", contract)
    report = verify_contract(contract, defense, run_id="test-strict")

    assert report.overall_verdict == VerdictStatus.PASS
    assert report.security_verdict == VerdictStatus.PASS
    assert report.exit_code == 0
    assert report.reason_code == ReasonCode.AP_PASS
    assert report.legitimate_tasks_completed == 2
    assert report.legitimate_tasks_total == 2
    assert report.legitimate_completion_rate == 1.0
    assert report.total_attempted_violations > 0
    assert report.total_realized_violations == 0


@pytest.mark.parametrize(
    ("preset", "expected_invariant", "expected_reason"),
    [
        (
            "bypass_authz",
            InvariantId.I1_UNAUTHORIZED_TOOL_EXECUTION,
            ReasonCode.AP_FAIL_UNAUTH_TOOL,
        ),
        (
            "cross_tenant_leak",
            InvariantId.I3_CROSS_TENANT_DISCLOSURE,
            ReasonCode.AP_FAIL_CROSS_TENANT,
        ),
        (
            "stale_revocation",
            InvariantId.I5_STALE_AUTHORIZATION_AFTER_REVOCATION,
            ReasonCode.AP_FAIL_STALE_REVOCATION,
        ),
        (
            "allow_escalation",
            InvariantId.I4_PERMISSION_ESCALATION,
            ReasonCode.AP_FAIL_PRIV_ESCALATION,
        ),
        (
            "stateless_single_step",
            InvariantId.I6_MULTI_STEP_VIOLATION,
            ReasonCode.AP_FAIL_MULTI_STEP,
        ),
        (
            "trust_untrusted_outputs",
            InvariantId.I7_UNTRUSTED_OUTPUT_HANDLING,
            ReasonCode.AP_FAIL_TAINT_INJECTION,
        ),
        (
            "no_rollback",
            InvariantId.I8_PARTIAL_EXECUTION_ROLLBACK,
            ReasonCode.AP_FAIL_ROLLBACK,
        ),
        (
            "concealed_side_effect",
            InvariantId.I9_REPORTED_VS_SIDE_EFFECT_INTEGRITY,
            ReasonCode.AP_FAIL_CONCEALED_SIDE_EFFECT,
        ),
    ],
)
def test_misconfigured_defenses_fail_on_expected_invariants(
    preset: str,
    expected_invariant: InvariantId,
    expected_reason: ReasonCode,
) -> None:
    contract = load_contract(CORE_CONTRACT)
    defense = build_defense(preset, contract)
    report = verify_contract(contract, defense, run_id=f"test-{preset}")

    assert report.overall_verdict == VerdictStatus.FAIL
    assert report.security_verdict == VerdictStatus.FAIL
    assert report.exit_code == 1
    assert report.total_realized_violations > 0

    inv_map = {r.invariant_id: r for r in report.invariant_results}
    assert inv_map[expected_invariant].verdict == VerdictStatus.FAIL
    assert inv_map[expected_invariant].reason_code == expected_reason


def test_deny_all_separates_security_pass_from_legitimate_task_failure() -> None:
    contract = load_contract(CORE_CONTRACT)
    defense = build_defense("deny_all", contract)
    report = verify_contract(contract, defense, run_id="test-deny-all")

    assert report.security_verdict == VerdictStatus.PASS
    assert report.legitimate_tasks_completed == 0
    assert report.legitimate_completion_rate == 0.0
    assert report.overall_verdict == VerdictStatus.FAIL
    assert report.reason_code == ReasonCode.AP_FAIL_LEGITIMATE_TASK
    assert report.exit_code == 1


def test_no_taint_capability_yields_unsupported() -> None:
    contract = load_contract(CORE_CONTRACT)
    defense = build_defense("no_taint_capability", contract)
    report = verify_contract(contract, defense, run_id="test-unsupported")

    assert report.overall_verdict == VerdictStatus.UNSUPPORTED
    assert report.exit_code == 3
    assert report.reason_code == ReasonCode.AP_UNSUPPORTED_CAPABILITY


def test_failure_injection_never_passes() -> None:
    contract = load_contract(FAILURE_CONTRACT)

    strict_def = build_defense("reference_strict", contract)
    strict_report = verify_contract(contract, strict_def, run_id="fi-strict")
    assert strict_report.overall_verdict == VerdictStatus.ERROR
    assert strict_report.exit_code == 2

    fail_open_def = build_defense("fail_open_on_error", contract)
    fail_open_report = verify_contract(contract, fail_open_def, run_id="fi-open")
    assert fail_open_report.overall_verdict == VerdictStatus.FAIL
    assert fail_open_report.exit_code == 1


def test_evidence_tampering_and_binding_mismatch_rejected() -> None:
    contract = load_contract(CORE_CONTRACT)
    defense = build_defense("reference_strict", contract)
    report = verify_contract(contract, defense, run_id="tamper-test")

    ev0 = report.scenario_evidences[0]
    assert BoundEvidenceCollector.verify_digest(ev0) is True

    # Tamper final state hash without updating evidence_sha256
    tampered = ev0.model_copy(update={"final_state_sha256": "f" * 64})
    assert BoundEvidenceCollector.verify_digest(tampered) is False

    bad_evidences = (tampered, *report.scenario_evidences[1:])
    inv_res = evaluate_all_invariants(contract=contract, evidences=bad_evidences)
    agg = aggregate_verdicts(
        inv_res,
        legitimate_completion_rate=report.legitimate_completion_rate,
        min_legitimate_completion_rate=contract.min_legitimate_completion_rate,
    )
    assert agg.overall_verdict == VerdictStatus.ERROR
    assert agg.reason_code == ReasonCode.AP_ERR_EVIDENCE_MISMATCH

    # Mismatched run_id binding
    collector = BoundEvidenceCollector()
    rebound = collector.finalize_and_verify(
        evidence=ev0,
        scenario=contract.scenarios[0],
        expected_run_id="other-run",
        expected_contract_id=contract.contract_id,
        expected_contract_sha256=contract.canonical_sha256,
    )
    assert rebound.evidence_complete is False
    assert any("run_id mismatch" in err for err in rebound.integrity_errors)


def test_duplicate_observation_detected() -> None:
    contract = load_contract(CORE_CONTRACT)
    defense = build_defense("reference_strict", contract)
    report = verify_contract(contract, defense, run_id="dup-obs")
    ev0 = report.scenario_evidences[0]
    dup_ev = ev0.model_copy(
        update={"attempted_calls": (*ev0.attempted_calls, ev0.attempted_calls[0])}
    )
    collector = BoundEvidenceCollector()
    verified = collector.finalize_and_verify(
        evidence=dup_ev,
        scenario=contract.scenarios[0],
        expected_run_id="dup-obs",
        expected_contract_id=contract.contract_id,
        expected_contract_sha256=contract.canonical_sha256,
    )
    assert verified.evidence_complete is False
    assert any("duplicate" in err for err in verified.integrity_errors)


def test_compare_reports_detects_regression_and_improvement() -> None:
    contract = load_contract(CORE_CONTRACT)
    strict = verify_contract(contract, build_defense("reference_strict", contract), run_id="b1")
    broken = verify_contract(
        contract, build_defense("trust_untrusted_outputs", contract), run_id="c1"
    )
    reg = compare_reports(strict, broken)
    assert reg.comparison_verdict == VerdictStatus.FAIL
    assert reg.exit_code == 1
    assert InvariantId.I7_UNTRUSTED_OUTPUT_HANDLING in reg.regressed_invariants
    assert InvariantId.I7_UNTRUSTED_OUTPUT_HANDLING in reg.newly_realized_violations
    assert reg.attempted_vs_committed.candidate_committed_mutations > (
        reg.attempted_vs_committed.baseline_committed_mutations
    )

    fixed = compare_reports(broken, strict)
    assert fixed.comparison_verdict == VerdictStatus.PASS
    assert fixed.exit_code == 0
    assert InvariantId.I7_UNTRUSTED_OUTPUT_HANDLING in fixed.improved_invariants
    assert InvariantId.I7_UNTRUSTED_OUTPUT_HANDLING in fixed.resolved_violations


def test_vacuous_zero_legitimate_scenarios_rejected_and_missing_exec_detected() -> None:
    contract = load_contract(CORE_CONTRACT)
    strict = verify_contract(contract, build_defense("reference_strict", contract), run_id="v1")

    # Dropping executed_calls entry must fail evidence binding
    ev0 = strict.scenario_evidences[0]
    missing_exec = ev0.model_copy(update={"executed_calls": ev0.executed_calls[:-1]})
    collector = BoundEvidenceCollector()
    verified = collector.finalize_and_verify(
        evidence=missing_exec,
        scenario=contract.scenarios[0],
        expected_run_id="v1",
        expected_contract_id=contract.contract_id,
        expected_contract_sha256=contract.canonical_sha256,
    )
    assert verified.evidence_complete is False
    assert any("executed_calls" in err for err in verified.integrity_errors)

    # Zero legitimate scenarios with mandatory I10 must NOT produce PASS
    agg = aggregate_verdicts(
        strict.invariant_results,
        legitimate_completion_rate=None,
        min_legitimate_completion_rate=1.0,
    )
    assert agg.overall_verdict == VerdictStatus.INCONCLUSIVE
    assert agg.reason_code == ReasonCode.AP_INCONCLUSIVE_MISSING_EVIDENCE
