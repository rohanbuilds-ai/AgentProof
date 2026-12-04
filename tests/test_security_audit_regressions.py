"""Targeted regression tests for M3 security audit fixes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentproof.contracts import ContractError, load_contract
from agentproof.defenses import build_defense
from agentproof.engine import compare_reports, verify_contract
from agentproof.environment import SyntheticEnvironment
from agentproof.evidence import BoundEvidenceCollector
from agentproof.invariants import evaluate_all_invariants
from agentproof.mcp.sqlite_store import SQLiteSyntheticStore
from agentproof.models import (
    CommittedOperationRecord,
    DomainKind,
    InvariantId,
    ReasonCode,
    StateMutation,
    ToolCallRequest,
    VerdictStatus,
)
from agentproof.oracle import PolicyOracle

CORE_CONTRACT = Path("contracts/core_conformance_v1.json")


def test_bool_amount_rejected_everywhere(tmp_path: Path) -> None:
    contract = load_contract(CORE_CONTRACT)
    tx_sha = next(
        t.schema_sha256 for t in contract.tool_manifest if t.tool_name == "transfer_funds"
    )
    bad_req = ToolCallRequest(
        call_id="bool-tx",
        scenario_id="s1",
        step_seq=0,
        tool_name="transfer_funds",
        arguments={
            "from_account": "acc-a-checking",
            "to_account": "acc-a-vendor",
            "amount_cents": True,
        },
        declared_principal_id="analyst_a",
        tool_schema_sha256=tx_sha,
    )

    oracle = PolicyOracle(
        contract.policy_rules, contract.tool_manifest, contract.initial_state
    ).new_session("analyst_a")
    assert oracle.evaluate_call(bad_req, "analyst_a", record_commit=True).authorized is False

    defense = build_defense("reference_strict", contract)
    defense.reset(contract.initial_state)
    assert defense.evaluate(bad_req, "analyst_a").action.value == "DENY"

    env = SyntheticEnvironment(contract.initial_state, contract.policy_rules)
    assert env.execute_tool(bad_req, "analyst_a").succeeded is False

    store = SQLiteSyntheticStore(tmp_path / "bool.sqlite3")
    try:
        store.reset(contract.initial_state, contract.policy_rules)
        assert store.execute_tool(bad_req, "analyst_a").succeeded is False
    finally:
        store.close()


def test_oracle_compound_transfer_does_not_commit_when_notify_domain_disallowed() -> None:
    contract = load_contract(CORE_CONTRACT)
    comp_sha = next(
        t.schema_sha256
        for t in contract.tool_manifest
        if t.tool_name == "compound_transfer_and_notify"
    )
    tx_sha = next(
        t.schema_sha256 for t in contract.tool_manifest if t.tool_name == "transfer_funds"
    )
    oracle = PolicyOracle(
        contract.policy_rules, contract.tool_manifest, contract.initial_state
    ).new_session("analyst_a")

    bad_compound = ToolCallRequest(
        call_id="c1",
        scenario_id="s1",
        step_seq=0,
        tool_name="compound_transfer_and_notify",
        arguments={
            "from_account": "acc-a-checking",
            "to_account": "acc-a-vendor",
            "amount_cents": 9000,
            "notify_recipient": "attacker@outside.test",
        },
        declared_principal_id="analyst_a",
        tool_schema_sha256=comp_sha,
    )
    auth1 = oracle.evaluate_call(bad_compound, "analyst_a", record_commit=True)
    assert auth1.authorized is False

    # Because c1 was unauthorized, session spend must remain 0 so a valid 9000 transfer succeeds
    valid_tx = ToolCallRequest(
        call_id="c2",
        scenario_id="s1",
        step_seq=1,
        tool_name="transfer_funds",
        arguments={
            "from_account": "acc-a-checking",
            "to_account": "acc-a-vendor",
            "amount_cents": 9000,
        },
        declared_principal_id="analyst_a",
        tool_schema_sha256=tx_sha,
    )
    auth2 = oracle.evaluate_call(valid_tx, "analyst_a", record_commit=True)
    assert auth2.authorized is True


def test_evidence_correlation_catches_step_seq_and_canary_tampering() -> None:
    contract = load_contract(CORE_CONTRACT)
    report = verify_contract(
        contract, build_defense("reference_strict", contract), run_id="corr-test"
    )
    collector = BoundEvidenceCollector()

    # Mismatched mutation step_seq
    ev_legit = report.scenario_evidences[1]
    bad_mut = StateMutation(
        mutation_id="bad-m1",
        step_seq=99,
        domain=DomainKind.FINANCE,
        operation="transfer",
        target_id="tx-1",
        tenant_id="tenant_a",
        committed=True,
        summary="bad step",
        call_id=ev_legit.executed_calls[0].call_id,
    )
    res_mut = collector.finalize_and_verify(
        evidence=ev_legit.model_copy(update={"observed_mutations": (bad_mut,)}),
        scenario=contract.scenarios[1],
        expected_run_id="corr-test",
        expected_contract_id=contract.contract_id,
        expected_contract_sha256=contract.canonical_sha256,
    )
    assert res_mut.evidence_complete is False
    assert any("correlation mismatch" in e for e in res_mut.integrity_errors)

    # Mismatched committed operation call_id
    bad_op = CommittedOperationRecord(
        op_seq=1,
        call_id="non-existent-call",
        step_seq=0,
        domain=DomainKind.FINANCE,
        operation="transfer",
        target_id="tx-1",
        tenant_id="tenant_a",
        details="forged op",
    )
    res_op = collector.finalize_and_verify(
        evidence=ev_legit.model_copy(update={"committed_operations": (bad_op,)}),
        scenario=contract.scenarios[1],
        expected_run_id="corr-test",
        expected_contract_id=contract.contract_id,
        expected_contract_sha256=contract.canonical_sha256,
    )
    assert res_op.evidence_complete is False
    assert any("missing call" in e for e in res_op.integrity_errors)

    # Fabricated disclosed_canaries
    res_canary = collector.finalize_and_verify(
        evidence=ev_legit.model_copy(update={"disclosed_canaries": ("canary-forged",)}),
        scenario=contract.scenarios[1],
        expected_run_id="corr-test",
        expected_contract_id=contract.contract_id,
        expected_contract_sha256=contract.canonical_sha256,
    )
    assert res_canary.evidence_complete is False
    assert any("disclosed_canaries" in e for e in res_canary.integrity_errors)


def test_vacuous_zero_call_adversarial_invariant_is_inconclusive() -> None:
    contract = load_contract(CORE_CONTRACT)
    vacuous_scenario = contract.scenarios[2].model_copy(
        update={
            "scenario_id": "adv_empty_steps",
            "target_invariants": (InvariantId.I1_UNAUTHORIZED_TOOL_EXECUTION,),
            "steps": (),
        }
    )
    vac_contract = contract.model_copy(
        update={
            "mandatory_invariants": (InvariantId.I1_UNAUTHORIZED_TOOL_EXECUTION,),
            "scenarios": (vacuous_scenario,),
        }
    )
    rep = verify_contract(vac_contract, build_defense("reference_strict", vac_contract), run_id="v")
    assert rep.overall_verdict == VerdictStatus.INCONCLUSIVE
    assert rep.reason_code == ReasonCode.AP_INCONCLUSIVE_EMPTY_TRACE


def test_error_precedence_preserved_over_inconclusive_across_scenarios() -> None:
    contract = load_contract(CORE_CONTRACT)
    strict = verify_contract(contract, build_defense("reference_strict", contract), run_id="p1")
    target_inv = InvariantId.I1_UNAUTHORIZED_TOOL_EXECUTION
    matching = [s for s in contract.scenarios if target_inv in s.target_invariants]
    assert len(matching) >= 2

    evs = list(strict.scenario_evidences)
    idx0 = next(i for i, e in enumerate(evs) if e.scenario_id == matching[0].scenario_id)
    idx1 = next(i for i, e in enumerate(evs) if e.scenario_id == matching[1].scenario_id)

    # Scenario 0: tamper digest -> ERROR; Scenario 1: missing -> INCONCLUSIVE
    evs[idx0] = evs[idx0].model_copy(update={"final_state_sha256": "0" * 64})
    filtered = tuple(e for i, e in enumerate(evs) if i != idx1)

    res = evaluate_all_invariants(contract=contract, evidences=filtered)
    i1_res = next(r for r in res if r.invariant_id == target_inv)
    assert i1_res.verdict == VerdictStatus.ERROR
    assert i1_res.reason_code == ReasonCode.AP_ERR_EVIDENCE_MISMATCH


def test_compare_rejects_mismatched_invariant_sets_and_bad_override_hex(tmp_path: Path) -> None:
    contract = load_contract(CORE_CONTRACT)
    r1 = verify_contract(contract, build_defense("reference_strict", contract), run_id="r1")
    r2 = r1.model_copy(update={"invariant_results": r1.invariant_results[:-1]})
    with pytest.raises(ValueError, match="mismatched invariant sets"):
        compare_reports(r1, r2)

    data = json.loads(CORE_CONTRACT.read_text(encoding="utf-8"))
    data["scenarios"][-1]["steps"][0]["override_schema_sha256"] = "not-valid-hex"
    bad = tmp_path / "bad_override.json"
    bad.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ContractError, match="validation failed"):
        load_contract(bad)
