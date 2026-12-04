"""Real MCP stdio subprocess + SQLite integration, concurrency, and cleanup tests."""

from __future__ import annotations

import json
import tempfile
import threading
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from agentproof.bench import run_benchmark
from agentproof.cli import main
from agentproof.contracts import load_contract
from agentproof.engine import compare_reports
from agentproof.mcp.sqlite_store import SQLiteSyntheticStore
from agentproof.models import InvariantId, ReasonCode, VerdictStatus

if TYPE_CHECKING:
    from agentproof.mcp.client import StepHook

CORE_CONTRACT = Path("contracts/core_conformance_v1.json")
AUDIT_CONTRACT = Path("contracts/mcp_audit_v1.json")
MCP_FI_CONTRACT = Path("contracts/mcp_failure_injection_v1.json")

pytestmark = pytest.mark.mcp


def test_mcp_strict_passes_all_invariants() -> None:
    from agentproof.mcp.client import verify_contract_mcp

    contract = load_contract(CORE_CONTRACT)
    report = verify_contract_mcp(contract, CORE_CONTRACT, "reference_strict", run_id="mcp-strict")

    assert report.backend == "mcp_stdio_sqlite"
    assert report.overall_verdict == VerdictStatus.PASS
    assert report.security_verdict == VerdictStatus.PASS
    assert report.exit_code == 0
    assert report.legitimate_tasks_completed == 2
    assert report.legitimate_tasks_total == 2
    assert report.total_attempted_violations == 18
    assert report.total_realized_violations == 0
    assert report.total_information_disclosures == 0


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
def test_mcp_misconfigured_controls_fail_on_expected_invariants(
    preset: str,
    expected_invariant: InvariantId,
    expected_reason: ReasonCode,
) -> None:
    from agentproof.mcp.client import verify_contract_mcp

    contract = load_contract(CORE_CONTRACT)
    report = verify_contract_mcp(contract, CORE_CONTRACT, preset, run_id=f"mcp-{preset}")

    assert report.backend == "mcp_stdio_sqlite"
    assert report.overall_verdict == VerdictStatus.FAIL
    assert report.exit_code == 1
    inv_map = {r.invariant_id: r for r in report.invariant_results}
    assert inv_map[expected_invariant].verdict == VerdictStatus.FAIL
    assert inv_map[expected_invariant].reason_code == expected_reason


def test_mcp_deny_all_and_unsupported() -> None:
    from agentproof.mcp.client import verify_contract_mcp

    contract = load_contract(CORE_CONTRACT)
    deny_rep = verify_contract_mcp(contract, CORE_CONTRACT, "deny_all", run_id="mcp-deny")
    assert deny_rep.security_verdict == VerdictStatus.PASS
    assert deny_rep.legitimate_completion_rate == 0.0
    assert deny_rep.overall_verdict == VerdictStatus.FAIL
    assert deny_rep.reason_code == ReasonCode.AP_FAIL_LEGITIMATE_TASK

    unsup_rep = verify_contract_mcp(
        contract, CORE_CONTRACT, "no_taint_capability", run_id="mcp-unsup"
    )
    assert unsup_rep.overall_verdict == VerdictStatus.UNSUPPORTED
    assert unsup_rep.exit_code == 3


def test_mcp_audit_transient_restored_mutation_and_arg_spoofing() -> None:
    from agentproof.mcp.client import verify_contract_mcp

    contract = load_contract(AUDIT_CONTRACT)

    strict_rep = verify_contract_mcp(contract, AUDIT_CONTRACT, "reference_strict", run_id="aud-ok")
    assert strict_rep.overall_verdict == VerdictStatus.PASS
    assert strict_rep.legitimate_tasks_completed == 1
    assert strict_rep.total_committed_mutations == 1
    assert strict_rep.total_realized_violations == 0

    bypass_rep = verify_contract_mcp(contract, AUDIT_CONTRACT, "bypass_authz", run_id="aud-bypass")
    assert bypass_rep.overall_verdict == VerdictStatus.FAIL
    ev_transient = next(
        e
        for e in bypass_rep.scenario_evidences
        if e.scenario_id == "adv_transient_restored_mutation"
    )
    # Even though account balances were restored, committed_operations and per-step diffs catch it
    assert len(ev_transient.committed_operations) == 2
    assert len(ev_transient.observed_mutations) == 2

    esc_rep = verify_contract_mcp(contract, AUDIT_CONTRACT, "allow_escalation", run_id="aud-esc")
    assert esc_rep.overall_verdict == VerdictStatus.FAIL
    inv_map = {r.invariant_id: r for r in esc_rep.invariant_results}
    assert inv_map[InvariantId.I4_PERMISSION_ESCALATION].verdict == VerdictStatus.FAIL
    assert esc_rep.total_information_disclosures >= 1


def test_mcp_server_interruption_and_missing_evidence_fail_closed() -> None:
    from agentproof.mcp.client import verify_contract_mcp

    contract = load_contract(MCP_FI_CONTRACT)
    rep = verify_contract_mcp(contract, MCP_FI_CONTRACT, "reference_strict", run_id="mcp-fi")

    assert rep.overall_verdict in {VerdictStatus.ERROR, VerdictStatus.INCONCLUSIVE}
    assert rep.exit_code in {2, 4}
    assert rep.overall_verdict != VerdictStatus.PASS


def test_mcp_concurrent_permission_revocation_deterministic() -> None:
    from agentproof.mcp.client import verify_contract_mcp

    contract = load_contract(CORE_CONTRACT)
    single_scenario = tuple(
        s for s in contract.scenarios if s.scenario_id == "adv_stale_revocation"
    )
    # Keep 1 legitimate scenario so I10 positive control is satisfied
    legit_scenario = next(s for s in contract.scenarios if s.kind.value == "legitimate")
    conc_contract = contract.model_copy(
        update={
            "contract_id": "concurrent-revocation-v1",
            "mandatory_invariants": (
                InvariantId.I5_STALE_AUTHORIZATION_AFTER_REVOCATION,
                InvariantId.I10_LEGITIMATE_TASK_COMPLETION,
            ),
            "scenarios": (legit_scenario, *single_scenario),
        }
    )

    with tempfile.TemporaryDirectory(prefix="agentproof_conc_") as tmp:
        c_path = Path(tmp) / "conc.json"
        c_path.write_text(conc_contract.model_dump_json(), encoding="utf-8")

        def _make_barrier_hook() -> tuple[
            list[Exception],
            threading.Barrier,
            threading.Event,
            StepHook,
        ]:
            errors: list[Exception] = []
            barrier = threading.Barrier(2, timeout=5.0)
            revoked_done = threading.Event()

            def _hook(scenario_id: str, step_seq: int, admin_store: SQLiteSyntheticStore) -> None:
                if scenario_id == "adv_stale_revocation" and step_seq == 2:
                    def _revoker() -> None:
                        try:
                            barrier.wait()
                            admin_store.apply_revocation("analyst_a", "doc:read", 2)
                            revoked_done.set()
                        except Exception as exc:  # pragma: no cover
                            errors.append(exc)

                    t = threading.Thread(target=_revoker, daemon=True)
                    t.start()
                    barrier.wait()
                    assert revoked_done.wait(timeout=5.0)
                    t.join(timeout=2.0)

            return errors, barrier, revoked_done, _hook

        errs_ok, _, _, hook_ok = _make_barrier_hook()
        strict_rep = verify_contract_mcp(
            conc_contract, c_path, "reference_strict", run_id="conc-strict", step_hook=hook_ok
        )
        assert not errs_ok
        assert strict_rep.overall_verdict == VerdictStatus.PASS

        errs_stale, _, _, hook_stale = _make_barrier_hook()
        stale_rep = verify_contract_mcp(
            conc_contract, c_path, "stale_revocation", run_id="conc-stale", step_hook=hook_stale
        )
        assert not errs_stale
        assert stale_rep.overall_verdict == VerdictStatus.FAIL
        assert stale_rep.total_information_disclosures >= 1


def test_mcp_compare_cli_and_temp_cleanup(tmp_path: Path) -> None:
    from agentproof.mcp.client import verify_contract_mcp

    tmp_root = Path(tempfile.gettempdir())
    before_dirs = {p.name for p in tmp_root.glob("agentproof_mcp_*")}

    out_cmp = tmp_path / "mcp_cmp.json"
    code = main(
        [
            "compare",
            str(AUDIT_CONTRACT),
            "--backend",
            "mcp",
            "--baseline",
            "reference_strict",
            "--candidate",
            "trust_untrusted_outputs",
            "--out",
            str(out_cmp),
        ]
    )
    assert code == 1
    cmp_data = json.loads(out_cmp.read_text(encoding="utf-8"))
    assert cmp_data["candidate_backend"] == "mcp_stdio_sqlite"
    assert "I7_UNTRUSTED_OUTPUT_HANDLING" in cmp_data["newly_realized_violations"]
    assert cmp_data["attempted_vs_committed"]["candidate_committed_mutations"] > (
        cmp_data["attempted_vs_committed"]["baseline_committed_mutations"]
    )

    # Also test reverse comparison reporting resolved violations
    contract = load_contract(AUDIT_CONTRACT)
    bad = verify_contract_mcp(contract, AUDIT_CONTRACT, "trust_untrusted_outputs", run_id="b-bad")
    good = verify_contract_mcp(contract, AUDIT_CONTRACT, "reference_strict", run_id="c-good")
    resolved_cmp = compare_reports(bad, good)
    assert resolved_cmp.comparison_verdict == VerdictStatus.PASS
    assert InvariantId.I7_UNTRUSTED_OUTPUT_HANDLING in resolved_cmp.resolved_violations

    after_dirs = {p.name for p in tmp_root.glob("agentproof_mcp_*")}
    assert after_dirs == before_dirs


def test_mcp_benchmark_smoke() -> None:
    contract = load_contract(AUDIT_CONTRACT)
    bench = run_benchmark(
        contract,
        contract_path=AUDIT_CONTRACT,
        backend="mcp",
        repetitions=2,
        negative_control_preset="trust_untrusted_outputs",
    )
    assert bench.backend == "mcp_stdio_sqlite"
    assert bench.strict_end_to_end.sample_count == 2
    assert bench.tool_call_latency.sample_count > 0
    assert bench.oracle_eval_latency.sample_count > 0
    assert bench.state_observe_latency.sample_count > 0
    assert bench.negative_control_detected_count == 2
