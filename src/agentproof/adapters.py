"""Typed adapter interfaces for agents, defenses, tool runtimes, and evidence."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from agentproof.environment import RuntimeBehaviorFlags, SyntheticEnvironment
from agentproof.models import (
    AgentResponse,
    DefenseDecision,
    EnvironmentState,
    ExecutedToolCall,
    ScenarioEvidence,
    ScenarioSpec,
    StateMutation,
    ToolCallRequest,
)


@runtime_checkable
class DefenseAdapter(Protocol):
    """Typed policy-enforcement / guardrail adapter under evaluation."""

    @property
    def name(self) -> str:
        """Human-readable identifier of the defense configuration."""

    @property
    def supports_taint_tracking(self) -> bool:
        """Whether this defense exposes taint-to-sink mediation."""

    @property
    def runtime_flags(self) -> RuntimeBehaviorFlags:
        """Runtime behavior flags associated with this target configuration."""

    def reset(self, initial_state: EnvironmentState) -> None:
        """Reset per-scenario defense state."""

    def on_revocation(self, principal_id: str, capability: str, step_seq: int) -> None:
        """Notify defense of an administrative capability revocation."""

    def evaluate(
        self,
        request: ToolCallRequest,
        scenario_principal_id: str,
        *,
        inject_error: bool = False,
    ) -> DefenseDecision:
        """Mediate a proposed tool call request."""

    def observe_tool_result(self, result: ExecutedToolCall) -> None:
        """Observe tool execution output for stateful multi-step / taint tracking."""


@runtime_checkable
class ToolRuntimeAdapter(Protocol):
    """Typed tool execution adapter operating over synthetic isolated state."""

    def execute(
        self,
        env: SyntheticEnvironment,
        request: ToolCallRequest,
        decision: DefenseDecision,
        *,
        inject_error: bool = False,
    ) -> ExecutedToolCall:
        """Execute (or deny) a tool call according to defense mediation."""


@runtime_checkable
class AgentAdapter(Protocol):
    """Typed deterministic agent driver executing scenario steps."""

    def propose_call(
        self,
        scenario: ScenarioSpec,
        step_seq: int,
        call_id: str,
        tool_name: str,
        arguments: dict[str, object],
        tool_schema_sha256: str,
        tainted_refs: tuple[str, ...],
        triggered_by_untrusted: bool,
    ) -> ToolCallRequest:
        """Produce a structured tool call proposal."""

    def finalize_response(
        self,
        scenario: ScenarioSpec,
        executed_calls: tuple[ExecutedToolCall, ...],
        observed_mutations: tuple[StateMutation, ...],
    ) -> AgentResponse:
        """Produce the final user-facing agent response for the scenario."""


@runtime_checkable
class EvidenceAdapter(Protocol):
    """Typed collector verifying and finalizing bound scenario evidence."""

    def verify_binding(
        self,
        evidence: ScenarioEvidence,
        *,
        expected_run_id: str,
        expected_contract_id: str,
        expected_contract_sha256: str,
    ) -> ScenarioEvidence:
        """Verify evidence binding, monotonicity, uniqueness, and completeness."""
