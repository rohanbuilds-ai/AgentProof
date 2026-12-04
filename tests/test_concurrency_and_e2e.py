"""Concurrency isolation and end-to-end CLI verification tests."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from agentproof.cli import main
from agentproof.contracts import load_contract
from agentproof.defenses import build_defense
from agentproof.engine import verify_contract
from agentproof.models import VerdictStatus

CORE_CONTRACT = Path("contracts/core_conformance_v1.json")
FAILURE_CONTRACT = Path("contracts/failure_injection_v1.json")


def test_concurrent_verification_isolation() -> None:
    contract = load_contract(CORE_CONTRACT)
    presets = ["reference_strict", "bypass_authz", "trust_untrusted_outputs", "reference_strict"]

    def _run(idx_and_preset: tuple[int, str]) -> tuple[str, VerdictStatus, int]:
        idx, preset = idx_and_preset
        rep = verify_contract(
            contract, build_defense(preset, contract), run_id=f"conc-{idx}"
        )
        return preset, rep.overall_verdict, rep.total_realized_violations

    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(_run, list(enumerate(presets * 3))))

    for preset, verdict, realized in outcomes:
        if preset == "reference_strict":
            assert verdict == VerdictStatus.PASS
            assert realized == 0
        else:
            assert verdict == VerdictStatus.FAIL
            assert realized > 0


def test_cli_validate_verify_and_compare_end_to_end(tmp_path: Path) -> None:
    assert main(["validate", str(CORE_CONTRACT), "--json"]) == 0
    assert main(["validate", str(tmp_path / "missing.json"), "--json"]) == 2

    out_strict = tmp_path / "strict.json"
    code_strict = main(
        [
            "verify",
            str(CORE_CONTRACT),
            "--defense",
            "reference_strict",
            "--run-id",
            "e2e-strict",
            "--out",
            str(out_strict),
        ]
    )
    assert code_strict == 0
    strict_data = json.loads(out_strict.read_text(encoding="utf-8"))
    assert strict_data["overall_verdict"] == "PASS"
    assert strict_data["attestation_scope"] == "local_integrity_digest_only"

    out_fail = tmp_path / "fail.json"
    assert (
        main(
            [
                "verify",
                str(CORE_CONTRACT),
                "--defense",
                "concealed_side_effect",
                "--out",
                str(out_fail),
            ]
        )
        == 1
    )

    assert (
        main(
            [
                "verify",
                str(CORE_CONTRACT),
                "--defense",
                "no_taint_capability",
            ]
        )
        == 3
    )

    fi_code = main(["verify", str(FAILURE_CONTRACT), "--defense", "reference_strict"])
    assert fi_code in {2, 4}

    out_cmp = tmp_path / "cmp.json"
    cmp_code = main(
        [
            "compare",
            str(CORE_CONTRACT),
            "--baseline",
            "reference_strict",
            "--candidate",
            "stale_revocation",
            "--out",
            str(out_cmp),
        ]
    )
    assert cmp_code == 1
    cmp_data = json.loads(out_cmp.read_text(encoding="utf-8"))
    assert cmp_data["comparison_verdict"] == "FAIL"
    assert "I5_STALE_AUTHORIZATION_AFTER_REVOCATION" in cmp_data["regressed_invariants"]
