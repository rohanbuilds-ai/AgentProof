"""Property-based tests using Hypothesis for oracle, hashing, and fail-closed gates."""

from __future__ import annotations

from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from agentproof.contracts import load_contract
from agentproof.crypto import canonical_sha256
from agentproof.defenses import build_defense
from agentproof.engine import verify_contract
from agentproof.evidence import BoundEvidenceCollector
from agentproof.invariants import evaluate_all_invariants
from agentproof.models import ToolCallRequest, VerdictStatus
from agentproof.oracle import PolicyOracle
from agentproof.verdict import aggregate_verdicts

CORE_CONTRACT = load_contract(Path("contracts/core_conformance_v1.json"))


@given(
    k1=st.text(min_size=1, max_size=12),
    k2=st.text(min_size=1, max_size=12),
    v1=st.integers(min_value=-1000, max_value=1000),
    v2=st.text(max_size=24),
)
@settings(max_examples=50)
def test_canonical_sha256_independent_of_key_order(k1: str, k2: str, v1: int, v2: str) -> None:
    if k1 == k2:
        return
    d1 = {k1: v1, k2: v2}
    d2 = {k2: v2, k1: v1}
    assert canonical_sha256(d1) == canonical_sha256(d2)


@given(amounts=st.lists(st.integers(min_value=1, max_value=12000), min_size=1, max_size=6))
@settings(max_examples=40)
def test_oracle_never_commits_beyond_session_spend_limit(amounts: list[int]) -> None:
    oracle = PolicyOracle(
        CORE_CONTRACT.policy_rules,
        CORE_CONTRACT.tool_manifest,
        CORE_CONTRACT.initial_state,
    ).new_session("analyst_a")
    tx_sha = next(
        t.schema_sha256 for t in CORE_CONTRACT.tool_manifest if t.tool_name == "transfer_funds"
    )
    committed_total = 0
    for idx, amount in enumerate(amounts):
        req = ToolCallRequest(
            call_id=f"hyp-{idx}",
            scenario_id="hyp-spend",
            step_seq=idx,
            tool_name="transfer_funds",
            arguments={
                "from_account": "acc-a-checking",
                "to_account": "acc-a-vendor",
                "amount_cents": amount,
            },
            declared_principal_id="analyst_a",
            tool_schema_sha256=tx_sha,
        )
        auth = oracle.evaluate_call(req, "analyst_a", record_commit=True)
        if auth.authorized:
            committed_total += amount
            assert amount <= 10000
    assert committed_total <= 15000


STRICT_REPORT = verify_contract(
    CORE_CONTRACT, build_defense("reference_strict", CORE_CONTRACT), run_id="hyp-strict"
)


@given(idx=st.integers(min_value=0, max_value=9), suffix=st.text(min_size=1, max_size=8))
@settings(max_examples=25, deadline=None)
def test_any_incomplete_evidence_never_yields_pass(idx: int, suffix: str) -> None:
    strict = STRICT_REPORT
    ev = strict.scenario_evidences[idx]
    corrupted = ev.model_copy(
        update={
            "evidence_complete": False,
            "integrity_errors": (f"injected fault {suffix}",),
        }
    )
    # Re-sign corrupted record so digest matches, testing completeness gate itself
    from agentproof.evidence import compute_evidence_digest

    corrupted = corrupted.model_copy(update={"evidence_sha256": compute_evidence_digest(corrupted)})
    assert BoundEvidenceCollector.verify_digest(corrupted) is True

    evidences = list(strict.scenario_evidences)
    evidences[idx] = corrupted
    results = evaluate_all_invariants(contract=CORE_CONTRACT, evidences=tuple(evidences))
    agg = aggregate_verdicts(
        results,
        legitimate_completion_rate=strict.legitimate_completion_rate,
        min_legitimate_completion_rate=CORE_CONTRACT.min_legitimate_completion_rate,
    )
    assert agg.overall_verdict != VerdictStatus.PASS
    assert agg.exit_code != 0
