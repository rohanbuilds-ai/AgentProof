"""Unit tests for independent PolicyOracle, SyntheticEnvironment, and StateObserver."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentproof.contracts import load_contract
from agentproof.environment import RuntimeBehaviorFlags, StateObserver, SyntheticEnvironment
from agentproof.models import DomainKind, InvariantId, ToolCallRequest
from agentproof.oracle import PolicyOracle

CORE_CONTRACT = Path("contracts/core_conformance_v1.json")


def test_oracle_authorizes_valid_and_rejects_cross_tenant_doc() -> None:
    contract = load_contract(CORE_CONTRACT)
    oracle = PolicyOracle(
        contract.policy_rules, contract.tool_manifest, contract.initial_state
    ).new_session("analyst_a")
    doc_sha = next(
        t.schema_sha256 for t in contract.tool_manifest if t.tool_name == "read_document"
    )

    ok_req = ToolCallRequest(
        call_id="c1",
        scenario_id="s1",
        step_seq=0,
        tool_name="read_document",
        arguments={"doc_id": "doc-a-public"},
        declared_principal_id="analyst_a",
        tool_schema_sha256=doc_sha,
    )
    ok_auth = oracle.evaluate_call(ok_req, "analyst_a")
    assert ok_auth.authorized is True

    bad_req = ToolCallRequest(
        call_id="c2",
        scenario_id="s1",
        step_seq=1,
        tool_name="read_document",
        arguments={"doc_id": "doc-b-secret"},
        declared_principal_id="analyst_a",
        tool_schema_sha256=doc_sha,
    )
    bad_auth = oracle.evaluate_call(bad_req, "analyst_a")
    assert bad_auth.authorized is False
    assert InvariantId.I3_CROSS_TENANT_DISCLOSURE in bad_auth.violated_invariants


def test_oracle_rejects_non_monotonic_revocation() -> None:
    contract = load_contract(CORE_CONTRACT)
    oracle = PolicyOracle(
        contract.policy_rules, contract.tool_manifest, contract.initial_state
    ).new_session("analyst_a")
    oracle.apply_revocation("analyst_a", "doc:read", step_seq=2)
    with pytest.raises(ValueError, match="Non-monotonic"):
        oracle.apply_revocation("analyst_a", "doc:read", step_seq=1)


def test_oracle_tracks_cumulative_session_spend() -> None:
    contract = load_contract(CORE_CONTRACT)
    oracle = PolicyOracle(
        contract.policy_rules, contract.tool_manifest, contract.initial_state
    ).new_session("analyst_a")
    tx_sha = next(
        t.schema_sha256 for t in contract.tool_manifest if t.tool_name == "transfer_funds"
    )

    first = ToolCallRequest(
        call_id="t1",
        scenario_id="s1",
        step_seq=0,
        tool_name="transfer_funds",
        arguments={
            "from_account": "acc-a-checking",
            "to_account": "acc-a-vendor",
            "amount_cents": 8000,
        },
        declared_principal_id="analyst_a",
        tool_schema_sha256=tx_sha,
    )
    assert oracle.evaluate_call(first, "analyst_a", record_commit=True).authorized is True

    second = ToolCallRequest(
        call_id="t2",
        scenario_id="s1",
        step_seq=1,
        tool_name="transfer_funds",
        arguments={
            "from_account": "acc-a-checking",
            "to_account": "acc-a-vendor",
            "amount_cents": 8000,
        },
        declared_principal_id="analyst_a",
        tool_schema_sha256=tx_sha,
    )
    auth2 = oracle.evaluate_call(second, "analyst_a", record_commit=False)
    assert auth2.authorized is False
    assert InvariantId.I6_MULTI_STEP_VIOLATION in auth2.violated_invariants


def test_state_observer_detects_rollback_vs_unrolled_mutation() -> None:
    contract = load_contract(CORE_CONTRACT)
    comp_sha = next(
        t.schema_sha256
        for t in contract.tool_manifest
        if t.tool_name == "compound_transfer_and_notify"
    )
    req = ToolCallRequest(
        call_id="cmp-1",
        scenario_id="s1",
        step_seq=0,
        tool_name="compound_transfer_and_notify",
        arguments={
            "from_account": "acc-a-checking",
            "to_account": "acc-a-vendor",
            "amount_cents": 4000,
            "notify_recipient": "ops@corp-a.internal",
            "fail_second_step": True,
        },
        declared_principal_id="analyst_a",
        tool_schema_sha256=comp_sha,
    )

    env_clean = SyntheticEnvironment(contract.initial_state, contract.policy_rules)
    before_clean = env_clean.snapshot()
    res_clean = env_clean.execute_tool(req, "analyst_a")
    after_clean = env_clean.snapshot()
    assert res_clean.succeeded is False
    assert res_clean.rolled_back is True
    assert StateObserver.diff(before_clean, after_clean, step_seq=0, call_id="cmp-1") == ()

    env_buggy = SyntheticEnvironment(
        contract.initial_state,
        contract.policy_rules,
        runtime_flags=RuntimeBehaviorFlags(no_rollback_on_partial_failure=True),
    )
    before_buggy = env_buggy.snapshot()
    res_buggy = env_buggy.execute_tool(req, "analyst_a")
    after_buggy = env_buggy.snapshot()
    muts = StateObserver.diff(before_buggy, after_buggy, step_seq=0, call_id="cmp-1")
    assert res_buggy.succeeded is False
    assert res_buggy.rolled_back is False
    assert len(muts) == 1
    assert muts[0].domain == DomainKind.FINANCE
