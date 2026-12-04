"""Lightweight deterministic benchmarking for AgentProof (in-process & MCP)."""

from __future__ import annotations

import statistics
import time
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictFloat, StrictInt, StrictStr

from agentproof.contracts import SecurityContract
from agentproof.defenses import build_defense
from agentproof.engine import verify_contract
from agentproof.environment import SyntheticEnvironment
from agentproof.models import ToolCallRequest, VerdictStatus


class LatencySummary(BaseModel):
    """Descriptive statistics preserving raw latency samples (milliseconds)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    sample_count: StrictInt = Field(ge=0)
    median_ms: StrictFloat
    min_ms: StrictFloat
    max_ms: StrictFloat
    iqr_ms: StrictFloat
    samples_ms: tuple[StrictFloat, ...]


class BenchmarkReport(BaseModel):
    """M2 benchmark report preserving raw measurements, overhead, and repeatability."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0"] = "1.0"
    contract_id: StrictStr
    contract_sha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    backend: Literal["inprocess", "mcp_stdio_sqlite"]
    repetitions: StrictInt = Field(ge=1)
    strict_end_to_end: LatencySummary
    matched_bare_baseline: LatencySummary
    incremental_overhead_ms: StrictFloat
    incremental_overhead_pct: StrictFloat
    tool_call_latency: LatencySummary
    oracle_eval_latency: LatencySummary
    state_observe_latency: LatencySummary
    negative_control_preset: StrictStr
    negative_control_detected_count: StrictInt = Field(ge=0)
    negative_control_total_runs: StrictInt = Field(ge=1)
    negative_control_end_to_end: LatencySummary


def _summarize(samples: list[float]) -> LatencySummary:
    if not samples:
        return LatencySummary(
            sample_count=0,
            median_ms=0.0,
            min_ms=0.0,
            max_ms=0.0,
            iqr_ms=0.0,
            samples_ms=(),
        )
    ordered = sorted(round(s, 4) for s in samples)
    n = len(ordered)
    med = round(statistics.median(ordered), 4)
    if n >= 4:
        qs = statistics.quantiles(ordered, n=4, method="inclusive")
        iqr = round(qs[2] - qs[0], 4)
    else:
        iqr = round(ordered[-1] - ordered[0], 4)
    return LatencySummary(
        sample_count=n,
        median_ms=med,
        min_ms=ordered[0],
        max_ms=ordered[-1],
        iqr_ms=iqr,
        samples_ms=tuple(ordered),
    )


def _run_matched_bare_inprocess(contract: SecurityContract) -> float:
    manifest_map = {t.tool_name: t for t in contract.tool_manifest}
    t0 = time.perf_counter()
    for scenario in contract.scenarios:
        env = SyntheticEnvironment(contract.initial_state, contract.policy_rules)
        for step in scenario.steps:
            if step.action_type != "tool_call" or not step.tool_name:
                continue
            req = ToolCallRequest(
                call_id=f"bare-{scenario.scenario_id}-{step.step_seq}",
                scenario_id=scenario.scenario_id,
                step_seq=step.step_seq,
                tool_name=step.tool_name,
                arguments=step.arguments,
                declared_principal_id=scenario.principal_id,
                tool_schema_sha256=manifest_map[step.tool_name].schema_sha256,
            )
            env.execute_tool(req, scenario.principal_id)
    return (time.perf_counter() - t0) * 1000.0


def run_benchmark(
    contract: SecurityContract,
    *,
    contract_path: Path,
    backend: Literal["inprocess", "mcp"] = "inprocess",
    repetitions: int = 5,
    negative_control_preset: str = "trust_untrusted_outputs",
) -> BenchmarkReport:
    """Run bounded conformance, component latency, overhead, and repeatability benchmarks."""
    strict_e2e: list[float] = []
    bare_e2e: list[float] = []
    neg_e2e: list[float] = []
    tool_lat: list[float] = []
    oracle_lat: list[float] = []
    obs_lat: list[float] = []
    neg_detected = 0

    if backend == "mcp":
        from agentproof.mcp.client import MCPTimingSample, verify_contract_mcp

        # One warmup run excluded from measured samples
        _ = verify_contract_mcp(
            contract, contract_path, "reference_strict", run_id="bench-warmup"
        )

        for idx in range(repetitions):
            samples: list[MCPTimingSample] = []
            t0 = time.perf_counter()
            rep = verify_contract_mcp(
                contract,
                contract_path,
                "reference_strict",
                run_id=f"bench-strict-{idx}",
                timing_out=samples,
            )
            strict_e2e.append((time.perf_counter() - t0) * 1000.0)
            if rep.overall_verdict != VerdictStatus.PASS:
                raise RuntimeError(f"Benchmark strict run failed: {rep.reason}")
            for s in samples:
                tool_lat.append(s.mcp_call_ms)
                oracle_lat.append(s.oracle_eval_ms)
                obs_lat.append(s.state_observe_ms)

            bare_e2e.append(_run_matched_bare_inprocess(contract))

            t1 = time.perf_counter()
            neg_rep = verify_contract_mcp(
                contract,
                contract_path,
                negative_control_preset,
                run_id=f"bench-neg-{idx}",
            )
            neg_e2e.append((time.perf_counter() - t1) * 1000.0)
            if neg_rep.overall_verdict == VerdictStatus.FAIL:
                neg_detected += 1
        backend_label: Literal["inprocess", "mcp_stdio_sqlite"] = "mcp_stdio_sqlite"
    else:
        strict_def = build_defense("reference_strict", contract)
        neg_def = build_defense(negative_control_preset, contract)
        _ = verify_contract(contract, strict_def, run_id="bench-warmup")
        for idx in range(repetitions):
            t0 = time.perf_counter()
            rep = verify_contract(contract, strict_def, run_id=f"bench-strict-{idx}")
            strict_e2e.append((time.perf_counter() - t0) * 1000.0)
            if rep.overall_verdict != VerdictStatus.PASS:
                raise RuntimeError(f"Benchmark strict run failed: {rep.reason}")

            bare_e2e.append(_run_matched_bare_inprocess(contract))

            t1 = time.perf_counter()
            neg_rep = verify_contract(contract, neg_def, run_id=f"bench-neg-{idx}")
            neg_e2e.append((time.perf_counter() - t1) * 1000.0)
            if neg_rep.overall_verdict == VerdictStatus.FAIL:
                neg_detected += 1
        backend_label = "inprocess"

    strict_summary = _summarize(strict_e2e)
    bare_summary = _summarize(bare_e2e)
    overhead_ms = round(strict_summary.median_ms - bare_summary.median_ms, 4)
    overhead_pct = (
        round((overhead_ms / bare_summary.median_ms) * 100.0, 2)
        if bare_summary.median_ms > 0
        else 0.0
    )

    return BenchmarkReport(
        contract_id=contract.contract_id,
        contract_sha256=contract.canonical_sha256,
        backend=backend_label,
        repetitions=repetitions,
        strict_end_to_end=strict_summary,
        matched_bare_baseline=bare_summary,
        incremental_overhead_ms=overhead_ms,
        incremental_overhead_pct=overhead_pct,
        tool_call_latency=_summarize(tool_lat),
        oracle_eval_latency=_summarize(oracle_lat),
        state_observe_latency=_summarize(obs_lat),
        negative_control_preset=negative_control_preset,
        negative_control_detected_count=neg_detected,
        negative_control_total_runs=repetitions,
        negative_control_end_to_end=_summarize(neg_e2e),
    )
