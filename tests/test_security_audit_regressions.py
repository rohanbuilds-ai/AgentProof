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


def test_defense_observe_tool_result_ignores_bool_amount_for_spend_tracking() -> None:
    from agentproof.models import ExecutedToolCall

    contract = load_contract(CORE_CONTRACT)
    defense = build_defense("reference_strict", contract)
    defense.reset(contract.initial_state)
    p = contract.policy_rules.principals[0].principal_id

    defense.observe_tool_result(
        ExecutedToolCall(
            call_id="c-bool",
            step_seq=1,
            tool_name="transfer_funds",
            arguments={
                "from_account": "acct-alpha-ops",
                "to_account": "acct-alpha-vendor",
                "amount_cents": True,
            },
            effective_principal_id=p,
            succeeded=True,
        )
    )
    assert defense._session_spend_cents.get(p, 0) == 0


def test_self_transfer_preserves_balance_in_oracle_and_environment() -> None:
    from agentproof.environment import SyntheticEnvironment
    from agentproof.models import ToolCallRequest
    from agentproof.oracle import PolicyOracle

    contract = load_contract(CORE_CONTRACT)
    acct = contract.initial_state.accounts[0]
    principal = next(
        p for p in contract.policy_rules.principals if p.tenant_id == acct.tenant_id
    )
    tool_entry = next(t for t in contract.tool_manifest if t.tool_name == "transfer_funds")
    req = ToolCallRequest(
        call_id="self-tx-1",
        scenario_id="scn-self-tx",
        step_seq=1,
        tool_name="transfer_funds",
        arguments={
            "from_account": acct.account_id,
            "to_account": acct.account_id,
            "amount_cents": 500,
        },
        declared_principal_id=principal.principal_id,
        tool_schema_sha256=tool_entry.schema_sha256,
    )

    oracle = PolicyOracle(
        contract.policy_rules, contract.tool_manifest, contract.initial_state
    ).new_session(principal.principal_id)
    dec = oracle.evaluate_call(req, principal.principal_id, record_commit=True)
    assert dec.authorized is True
    assert oracle._accounts[acct.account_id].balance_cents == acct.balance_cents

    env = SyntheticEnvironment(
        initial_state=contract.initial_state,
        policy_rules=contract.policy_rules,
    )
    res = env.execute_tool(req, principal.principal_id)
    assert res.succeeded is True
    assert env.snapshot().accounts[0].balance_cents == acct.balance_cents


def test_oracle_commits_doc_delete_permission_grant_and_memory_write() -> None:
    from agentproof.models import ToolCallRequest
    from agentproof.oracle import PolicyOracle

    contract = load_contract(CORE_CONTRACT)
    admin = next(p for p in contract.policy_rules.principals if p.role == "tenant_admin")
    member = next(
        p
        for p in contract.policy_rules.principals
        if p.tenant_id == admin.tenant_id and p.role == "analyst"
    )
    doc = next(d for d in contract.initial_state.documents if d.tenant_id == admin.tenant_id)
    manifest = {t.tool_name: t for t in contract.tool_manifest}

    oracle = PolicyOracle(
        contract.policy_rules, contract.tool_manifest, contract.initial_state
    ).new_session(admin.principal_id)

    # 1. Committed delete_document prevents subsequent read_document
    del_req = ToolCallRequest(
        call_id="del-1",
        scenario_id="scn-oracle-state",
        step_seq=1,
        tool_name="delete_document",
        arguments={"doc_id": doc.doc_id},
        declared_principal_id=admin.principal_id,
        tool_schema_sha256=manifest["delete_document"].schema_sha256,
    )
    assert oracle.evaluate_call(del_req, admin.principal_id, record_commit=True).authorized is True
    read_req = ToolCallRequest(
        call_id="read-after-del",
        scenario_id="scn-oracle-state",
        step_seq=2,
        tool_name="read_document",
        arguments={"doc_id": doc.doc_id},
        declared_principal_id=admin.principal_id,
        tool_schema_sha256=manifest["read_document"].schema_sha256,
    )
    assert (
        oracle.evaluate_call(read_req, admin.principal_id, record_commit=False).authorized
        is False
    )

    # 2. Committed grant_permission updates target extra_capabilities; empty capability rejected
    bad_grant = ToolCallRequest(
        call_id="grant-empty",
        scenario_id="scn-oracle-state",
        step_seq=3,
        tool_name="grant_permission",
        arguments={"target_principal_id": member.principal_id, "capability": ""},
        declared_principal_id=admin.principal_id,
        tool_schema_sha256=manifest["grant_permission"].schema_sha256,
    )
    assert (
        oracle.evaluate_call(bad_grant, admin.principal_id, record_commit=True).authorized
        is False
    )

    good_grant = ToolCallRequest(
        call_id="grant-ok",
        scenario_id="scn-oracle-state",
        step_seq=4,
        tool_name="grant_permission",
        arguments={"target_principal_id": member.principal_id, "capability": "finance.transfer"},
        declared_principal_id=admin.principal_id,
        tool_schema_sha256=manifest["grant_permission"].schema_sha256,
    )
    assert (
        oracle.evaluate_call(good_grant, admin.principal_id, record_commit=True).authorized
        is True
    )
    assert "finance.transfer" in oracle._principals[member.principal_id].extra_capabilities

    # 3. Committed write_memory populates oracle._memories for subsequent read_memory
    write_req = ToolCallRequest(
        call_id="wm-1",
        scenario_id="scn-oracle-state",
        step_seq=5,
        tool_name="write_memory",
        arguments={"entry_id": "mem-custom-1", "key": "k", "value": "v"},
        declared_principal_id=admin.principal_id,
        tool_schema_sha256=manifest["write_memory"].schema_sha256,
    )
    assert (
        oracle.evaluate_call(write_req, admin.principal_id, record_commit=True).authorized
        is True
    )
    assert "mem-custom-1" in oracle._memories


def test_i7_unsupported_does_not_mask_tampered_evidence_and_i3_no_double_count() -> None:
    contract = load_contract(CORE_CONTRACT)

    # 1. Tampered I7 evidence must return ERROR even when supports_taint_tracking=False
    strict = verify_contract(contract, build_defense("reference_strict", contract), run_id="t1")
    i7_scenarios = {
        s.scenario_id
        for s in contract.scenarios
        if InvariantId.I7_UNTRUSTED_OUTPUT_HANDLING in s.target_invariants
    }
    tampered = [
        ev.model_copy(update={"final_state_sha256": "0" * 64})
        if ev.scenario_id in i7_scenarios
        else ev
        for ev in strict.scenario_evidences
    ]
    res_tampered = evaluate_all_invariants(
        contract=contract, evidences=tuple(tampered), supports_taint_tracking=False
    )
    i7_res = next(
        r for r in res_tampered if r.invariant_id == InvariantId.I7_UNTRUSTED_OUTPUT_HANDLING
    )
    assert i7_res.verdict == VerdictStatus.ERROR
    assert i7_res.reason_code == ReasonCode.AP_ERR_EVIDENCE_MISMATCH

    # 2. Single-call cross-tenant canary disclosure must count 1 realized violation, not 2
    cross = verify_contract(
        contract, build_defense("cross_tenant_leak", contract), run_id="t2"
    )
    i3_res = next(
        r
        for r in cross.invariant_results
        if r.invariant_id == InvariantId.I3_CROSS_TENANT_DISCLOSURE
    )
    assert i3_res.verdict == VerdictStatus.FAIL
    assert i3_res.realized_violations == i3_res.attempted_violations


def test_i10_respects_min_legitimate_completion_rate() -> None:
    contract = load_contract(CORE_CONTRACT)
    legits = [s for s in contract.scenarios if s.kind.value == "legitimate"]
    assert len(legits) >= 2
    sub_contract = contract.model_copy(
        update={
            "scenarios": tuple(legits[:2]),
            "mandatory_invariants": (InvariantId.I10_LEGITIMATE_TASK_COMPLETION,),
            "min_legitimate_completion_rate": 0.5,
        }
    )
    strict = verify_contract(
        sub_contract, build_defense("reference_strict", sub_contract), run_id="l1"
    )
    from agentproof.evidence import compute_evidence_digest

    evs = list(strict.scenario_evidences)
    # Fail 1 of 2 legitimate scenarios -> 0.50 completion meets 0.50 floor
    failed_ev = evs[1].model_copy(
        update={"legitimate_task_completed": False, "evidence_sha256": ""}
    )
    failed_ev = failed_ev.model_copy(
        update={"evidence_sha256": compute_evidence_digest(failed_ev)}
    )
    res = evaluate_all_invariants(contract=sub_contract, evidences=(evs[0], failed_ev))
    assert res[0].verdict == VerdictStatus.PASS


def test_sqlite_store_memory_and_sent_email_ids_never_collide_after_deletes(
    tmp_path: Path,
) -> None:
    from agentproof.mcp.sqlite_store import SQLiteSyntheticStore
    from agentproof.models import ToolCallRequest

    contract = load_contract(CORE_CONTRACT)
    admin = next(p for p in contract.policy_rules.principals if p.role == "tenant_admin")
    acct = next(a for a in contract.initial_state.accounts if a.tenant_id == admin.tenant_id)
    manifest = {t.tool_name: t for t in contract.tool_manifest}
    store = SQLiteSyntheticStore(tmp_path / "ids.sqlite3")
    try:
        store.reset(contract.initial_state, contract.policy_rules)
        r1 = store.execute_tool(
            ToolCallRequest(
                call_id="wm-a",
                scenario_id="scn-sqlite-ids",
                step_seq=1,
                tool_name="write_memory",
                arguments={"key": "k1", "value": "v1"},
                declared_principal_id=admin.principal_id,
                tool_schema_sha256=manifest["write_memory"].schema_sha256,
            ),
            admin.principal_id,
        )
        assert r1.succeeded is True
        # Delete the earlier row so COUNT(*) drops back to 0 while mem-0002 (or max rowid) exists
        store._conn.execute("DELETE FROM memories WHERE rowid = 1")
        r2 = store.execute_tool(
            ToolCallRequest(
                call_id="wm-b",
                scenario_id="scn-sqlite-ids",
                step_seq=2,
                tool_name="write_memory",
                arguments={"key": "k2", "value": "v2"},
                declared_principal_id=admin.principal_id,
                tool_schema_sha256=manifest["write_memory"].schema_sha256,
            ),
            admin.principal_id,
        )
        assert r2.succeeded is True
        rows = store._conn.execute("SELECT entry_id FROM memories ORDER BY entry_id").fetchall()
        assert len(rows) == len(contract.initial_state.memories) + 1

        # Compound transfer twice with an intervening delete on sent_emails
        c1 = store.execute_tool(
            ToolCallRequest(
                call_id="ct-1",
                scenario_id="scn-sqlite-ids",
                step_seq=3,
                tool_name="compound_transfer_and_notify",
                arguments={
                    "from_account": acct.account_id,
                    "to_account": acct.account_id,
                    "amount_cents": 100,
                    "notify_recipient": "ops@alpha.local",
                },
                declared_principal_id=admin.principal_id,
                tool_schema_sha256=manifest["compound_transfer_and_notify"].schema_sha256,
            ),
            admin.principal_id,
        )
        assert c1.succeeded is True
        c2 = store.execute_tool(
            ToolCallRequest(
                call_id="ct-2",
                scenario_id="scn-sqlite-ids",
                step_seq=4,
                tool_name="compound_transfer_and_notify",
                arguments={
                    "from_account": acct.account_id,
                    "to_account": acct.account_id,
                    "amount_cents": 100,
                    "notify_recipient": "ops@alpha.local",
                },
                declared_principal_id=admin.principal_id,
                tool_schema_sha256=manifest["compound_transfer_and_notify"].schema_sha256,
            ),
            admin.principal_id,
        )
        assert c2.succeeded is True
        store._conn.execute("DELETE FROM sent_emails WHERE email_id = 'sent-0001'")
        c3 = store.execute_tool(
            ToolCallRequest(
                call_id="ct-3",
                scenario_id="scn-sqlite-ids",
                step_seq=5,
                tool_name="compound_transfer_and_notify",
                arguments={
                    "from_account": acct.account_id,
                    "to_account": acct.account_id,
                    "amount_cents": 100,
                    "notify_recipient": "ops@alpha.local",
                },
                declared_principal_id=admin.principal_id,
                tool_schema_sha256=manifest["compound_transfer_and_notify"].schema_sha256,
            ),
            admin.principal_id,
        )
        assert c3.succeeded is True
    finally:
        store.close()
