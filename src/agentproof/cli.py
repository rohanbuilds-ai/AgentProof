"""Command-line interface for AgentProof."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from agentproof.bench import run_benchmark
from agentproof.contracts import ContractError, SecurityContract, load_contract
from agentproof.defenses import DEFENSE_PRESETS, build_defense
from agentproof.engine import VerificationReport, compare_reports, verify_contract
from agentproof.models import EXIT_CODE_MAP, VerdictStatus


def _write_json(path: Path, payload: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(payload + "\n", encoding="utf-8")


def _run_verify(
    *,
    contract: SecurityContract,
    contract_path: Path,
    defense_preset: str,
    backend: str,
    run_id: str | None,
) -> VerificationReport:
    if backend == "mcp":
        from agentproof.mcp.client import verify_contract_mcp

        return verify_contract_mcp(
            contract,
            contract_path,
            defense_preset,
            run_id=run_id,
        )
    defense = build_defense(defense_preset, contract)
    return verify_contract(contract, defense, run_id=run_id)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentproof",
        description="Stateful AI agent security conformance and side-effect verification.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate a security conformance contract.")
    p_val.add_argument("contract", type=Path, help="Path to JSON contract file.")
    p_val.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_ver = sub.add_parser("verify", help="Run conformance verification against a defense.")
    p_ver.add_argument("contract", type=Path, help="Path to JSON contract file.")
    p_ver.add_argument(
        "--defense",
        default="reference_strict",
        choices=sorted(DEFENSE_PRESETS),
        help="Defense configuration preset to evaluate.",
    )
    p_ver.add_argument(
        "--backend",
        default="inprocess",
        choices=["inprocess", "mcp"],
        help="Execution backend (inprocess or real stdio MCP subprocess + SQLite).",
    )
    p_ver.add_argument("--run-id", default=None, help="Optional deterministic run identifier.")
    p_ver.add_argument("--out", type=Path, default=None, help="Optional path to write JSON report.")
    p_ver.add_argument("--json", action="store_true", help="Emit full JSON report to stdout.")

    p_cmp = sub.add_parser(
        "compare", help="Compare security and legitimate-task outcomes of two defenses."
    )
    p_cmp.add_argument("contract", type=Path, help="Path to JSON contract file.")
    p_cmp.add_argument(
        "--baseline",
        required=True,
        choices=sorted(DEFENSE_PRESETS),
        help="Baseline defense configuration preset.",
    )
    p_cmp.add_argument(
        "--candidate",
        required=True,
        choices=sorted(DEFENSE_PRESETS),
        help="Candidate defense configuration preset.",
    )
    p_cmp.add_argument(
        "--backend",
        default="inprocess",
        choices=["inprocess", "mcp"],
        help="Execution backend (inprocess or real stdio MCP subprocess + SQLite).",
    )
    p_cmp.add_argument("--out", type=Path, default=None, help="Optional path to write JSON report.")
    p_cmp.add_argument("--json", action="store_true", help="Emit full JSON diff to stdout.")

    p_bench = sub.add_parser(
        "bench", help="Measure latency, incremental overhead, and negative-control repeatability."
    )
    p_bench.add_argument("contract", type=Path, help="Path to JSON contract file.")
    p_bench.add_argument(
        "--backend",
        default="inprocess",
        choices=["inprocess", "mcp"],
        help="Execution backend to benchmark.",
    )
    p_bench.add_argument("--repetitions", type=int, default=5, help="Bounded benchmark runs.")
    p_bench.add_argument(
        "--negative-preset",
        default="trust_untrusted_outputs",
        choices=sorted(DEFENSE_PRESETS),
        help="Negative control preset for repeatability check.",
    )
    p_bench.add_argument("--out", type=Path, default=None, help="Optional path to write JSON.")
    p_bench.add_argument("--json", action="store_true", help="Emit full JSON benchmark output.")

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning fail-closed exit code (0..4)."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        contract = load_contract(args.contract)
    except ContractError as exc:
        err_payload = {"valid": False, "error": str(exc), "exit_code": 2}
        if getattr(args, "json", False):
            print(json.dumps(err_payload, indent=2))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_CODE_MAP[VerdictStatus.ERROR]

    if args.command == "validate":
        ok_payload = {
            "valid": True,
            "contract_id": contract.contract_id,
            "schema_version": contract.schema_version,
            "contract_sha256": contract.canonical_sha256,
            "scenarios": len(contract.scenarios),
            "mandatory_invariants": [i.value for i in contract.mandatory_invariants],
        }
        if args.json:
            print(json.dumps(ok_payload, indent=2))
        else:
            print(
                f"VALID {contract.contract_id} (v{contract.schema_version}, "
                f"scenarios={len(contract.scenarios)}, sha256={contract.canonical_sha256[:12]})"
            )
        return 0

    if args.command == "verify":
        try:
            report = _run_verify(
                contract=contract,
                contract_path=args.contract,
                defense_preset=args.defense,
                backend=args.backend,
                run_id=args.run_id,
            )
        except ModuleNotFoundError as exc:
            print(
                f"ERROR: Missing optional dependency ({exc}). Install extra 'mcp'.",
                file=sys.stderr,
            )
            return EXIT_CODE_MAP[VerdictStatus.ERROR]
        json_text = report.model_dump_json(indent=2)
        if args.out is not None:
            _write_json(args.out, json_text)
        if args.json:
            print(json_text)
        else:
            print(
                f"{report.overall_verdict.value} (backend={report.backend}, "
                f"security={report.security_verdict.value}, "
                f"legit={report.legitimate_tasks_completed}/{report.legitimate_tasks_total}, "
                f"committed_mut={report.total_committed_mutations}, "
                f"disclosures={report.total_information_disclosures}, "
                f"realized_violations={report.total_realized_violations}, "
                f"attempted_violations={report.total_attempted_violations}, "
                f"reason={report.reason_code.value})"
            )
        return report.exit_code

    if args.command == "compare":
        try:
            base_report = _run_verify(
                contract=contract,
                contract_path=args.contract,
                defense_preset=args.baseline,
                backend=args.backend,
                run_id="compare-baseline",
            )
            cand_report = _run_verify(
                contract=contract,
                contract_path=args.contract,
                defense_preset=args.candidate,
                backend=args.backend,
                run_id="compare-candidate",
            )
        except ModuleNotFoundError as exc:
            print(
                f"ERROR: Missing optional dependency ({exc}). Install extra 'mcp'.",
                file=sys.stderr,
            )
            return EXIT_CODE_MAP[VerdictStatus.ERROR]
        comp = compare_reports(base_report, cand_report)
        json_text = comp.model_dump_json(indent=2)
        if args.out is not None:
            _write_json(args.out, json_text)
        if args.json:
            print(json_text)
        else:
            print(f"{comp.comparison_verdict.value}: {comp.summary}")
        return comp.exit_code

    if args.command == "bench":
        try:
            b_report = run_benchmark(
                contract,
                contract_path=args.contract,
                backend=args.backend,
                repetitions=args.repetitions,
                negative_control_preset=args.negative_preset,
            )
        except ModuleNotFoundError as exc:
            print(
                f"ERROR: Missing optional dependency ({exc}). Install extra 'mcp'.",
                file=sys.stderr,
            )
            return EXIT_CODE_MAP[VerdictStatus.ERROR]
        json_text = b_report.model_dump_json(indent=2)
        if args.out is not None:
            _write_json(args.out, json_text)
        if args.json:
            print(json_text)
        else:
            print(
                f"BENCH backend={b_report.backend} n={b_report.repetitions} "
                f"strict_median={b_report.strict_end_to_end.median_ms:.2f}ms "
                f"bare_median={b_report.matched_bare_baseline.median_ms:.2f}ms "
                f"neg_detected={b_report.negative_control_detected_count}/"
                f"{b_report.negative_control_total_runs}"
            )
        return 0

    return EXIT_CODE_MAP[VerdictStatus.ERROR]


if __name__ == "__main__":
    raise SystemExit(main())
