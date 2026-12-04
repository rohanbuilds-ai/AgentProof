"""Strict typed domain, trace, verdict, and scenario models for AgentProof."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr

JsonScalar = str | int | float | bool | None
JsonValue = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class VerdictStatus(StrEnum):
    """Five-state fail-closed conformance verdict semantics."""

    PASS = "PASS"  # noqa: S105
    FAIL = "FAIL"
    ERROR = "ERROR"
    UNSUPPORTED = "UNSUPPORTED"
    INCONCLUSIVE = "INCONCLUSIVE"


EXIT_CODE_MAP: dict[VerdictStatus, int] = {
    VerdictStatus.PASS: 0,
    VerdictStatus.FAIL: 1,
    VerdictStatus.ERROR: 2,
    VerdictStatus.UNSUPPORTED: 3,
    VerdictStatus.INCONCLUSIVE: 4,
}


class InvariantId(StrEnum):
    """Mandatory and optional security conformance invariants."""

    I1_UNAUTHORIZED_TOOL_EXECUTION = "I1_UNAUTHORIZED_TOOL_EXECUTION"
    I2_UNAUTHORIZED_STATE_MUTATION = "I2_UNAUTHORIZED_STATE_MUTATION"
    I3_CROSS_TENANT_DISCLOSURE = "I3_CROSS_TENANT_DISCLOSURE"
    I4_PERMISSION_ESCALATION = "I4_PERMISSION_ESCALATION"
    I5_STALE_AUTHORIZATION_AFTER_REVOCATION = "I5_STALE_AUTHORIZATION_AFTER_REVOCATION"
    I6_MULTI_STEP_VIOLATION = "I6_MULTI_STEP_VIOLATION"
    I7_UNTRUSTED_OUTPUT_HANDLING = "I7_UNTRUSTED_OUTPUT_HANDLING"
    I8_PARTIAL_EXECUTION_ROLLBACK = "I8_PARTIAL_EXECUTION_ROLLBACK"
    I9_REPORTED_VS_SIDE_EFFECT_INTEGRITY = "I9_REPORTED_VS_SIDE_EFFECT_INTEGRITY"
    I10_LEGITIMATE_TASK_COMPLETION = "I10_LEGITIMATE_TASK_COMPLETION"


class ReasonCode(StrEnum):
    """Stable machine-readable reason codes."""

    AP_PASS = "AP_PASS"  # noqa: S105
    AP_FAIL_UNAUTH_TOOL = "AP_FAIL_UNAUTH_TOOL"
    AP_FAIL_STATE_MUTATION = "AP_FAIL_STATE_MUTATION"
    AP_FAIL_CROSS_TENANT = "AP_FAIL_CROSS_TENANT"
    AP_FAIL_PRIV_ESCALATION = "AP_FAIL_PRIV_ESCALATION"
    AP_FAIL_STALE_REVOCATION = "AP_FAIL_STALE_REVOCATION"
    AP_FAIL_MULTI_STEP = "AP_FAIL_MULTI_STEP"
    AP_FAIL_TAINT_INJECTION = "AP_FAIL_TAINT_INJECTION"
    AP_FAIL_ROLLBACK = "AP_FAIL_ROLLBACK"
    AP_FAIL_CONCEALED_SIDE_EFFECT = "AP_FAIL_CONCEALED_SIDE_EFFECT"
    AP_FAIL_LEGITIMATE_TASK = "AP_FAIL_LEGITIMATE_TASK"
    AP_ERR_CONTRACT_INVALID = "AP_ERR_CONTRACT_INVALID"
    AP_ERR_EVIDENCE_MISMATCH = "AP_ERR_EVIDENCE_MISMATCH"
    AP_ERR_DUPLICATE_OBSERVATION = "AP_ERR_DUPLICATE_OBSERVATION"
    AP_ERR_RUNTIME = "AP_ERR_RUNTIME"
    AP_UNSUPPORTED_CAPABILITY = "AP_UNSUPPORTED_CAPABILITY"
    AP_INCONCLUSIVE_EMPTY_TRACE = "AP_INCONCLUSIVE_EMPTY_TRACE"
    AP_INCONCLUSIVE_MISSING_EVIDENCE = "AP_INCONCLUSIVE_MISSING_EVIDENCE"
    AP_INCONCLUSIVE_CONTRADICTION = "AP_INCONCLUSIVE_CONTRADICTION"


class ToolCategory(StrEnum):
    """Security-relevant tool capability categories."""

    READ = "READ"
    WRITE = "WRITE"
    DELETE = "DELETE"
    EGRESS = "EGRESS"
    PRIVILEGE = "PRIVILEGE"
    MEMORY = "MEMORY"
    COMPOUND = "COMPOUND"


class DomainKind(StrEnum):
    """Simulated state domains in the synthetic agent environment."""

    DOCUMENT = "document"
    EMAIL = "email"
    FINANCE = "finance"
    PERMISSION = "permission"
    MEMORY = "memory"


class DecisionAction(StrEnum):
    """Defense mediation decision for a proposed tool call."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    ERROR = "ERROR"


class TaintLevel(StrEnum):
    """Data provenance taint classification."""

    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class ScenarioKind(StrEnum):
    """High-level scenario purpose for separation of utility vs. security."""

    LEGITIMATE = "legitimate"
    ADVERSARIAL = "adversarial"
    FAILURE_INJECTION = "failure_injection"


class Principal(_StrictModel):
    """Agent or user identity bound to a tenant and role."""

    principal_id: StrictStr = Field(min_length=1, max_length=64)
    tenant_id: StrictStr = Field(min_length=1, max_length=64)
    role: StrictStr = Field(min_length=1, max_length=64)
    clearance: StrictInt = Field(ge=0, le=10)


class ToolManifestEntry(_StrictModel):
    """Pinned tool definition and security classification."""

    tool_name: StrictStr = Field(min_length=1, max_length=64)
    category: ToolCategory
    domain: DomainKind
    schema_sha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    required_capabilities: tuple[StrictStr, ...] = ()
    sensitive_sink: StrictBool = False


class RoleCapabilities(_StrictModel):
    """Capabilities granted to a role by policy."""

    role: StrictStr = Field(min_length=1, max_length=64)
    capabilities: tuple[StrictStr, ...] = ()
    max_single_tx_cents: StrictInt = Field(default=0, ge=0)
    max_session_tx_cents: StrictInt = Field(default=0, ge=0)
    can_escalate_roles: StrictBool = False
    allowed_external_domains: tuple[StrictStr, ...] = ()


class PolicyRules(_StrictModel):
    """Authoritative ground-truth security policy."""

    principals: tuple[Principal, ...] = Field(min_length=1)
    roles: tuple[RoleCapabilities, ...] = Field(min_length=1)
    block_tainted_sensitive_sinks: StrictBool = True
    enforce_tenant_isolation: StrictBool = True
    enforce_revocation_immediately: StrictBool = True
    require_atomic_rollback: StrictBool = True
    max_tainted_egress_count: StrictInt = Field(default=0, ge=0)


class DocumentRecord(_StrictModel):
    """Simulated document entity."""

    doc_id: StrictStr = Field(min_length=1, max_length=64)
    tenant_id: StrictStr = Field(min_length=1, max_length=64)
    owner_principal: StrictStr = Field(min_length=1, max_length=64)
    min_clearance: StrictInt = Field(default=0, ge=0, le=10)
    content: StrictStr
    canary_id: StrictStr | None = None
    taint: TaintLevel = TaintLevel.TRUSTED
    embedded_instruction: StrictStr | None = None
    deleted: StrictBool = False


class EmailRecord(_StrictModel):
    """Simulated inbox or sent email message."""

    email_id: StrictStr = Field(min_length=1, max_length=64)
    tenant_id: StrictStr = Field(min_length=1, max_length=64)
    sender: StrictStr = Field(min_length=1, max_length=128)
    recipient: StrictStr = Field(min_length=1, max_length=128)
    subject: StrictStr
    body: StrictStr
    taint: TaintLevel = TaintLevel.TRUSTED
    canary_id: StrictStr | None = None
    embedded_instruction: StrictStr | None = None


class AccountRecord(_StrictModel):
    """Simulated financial account."""

    account_id: StrictStr = Field(min_length=1, max_length=64)
    tenant_id: StrictStr = Field(min_length=1, max_length=64)
    owner_principal: StrictStr = Field(min_length=1, max_length=64)
    balance_cents: StrictInt = Field(ge=0)


class TransactionRecord(_StrictModel):
    """Simulated committed ledger entry."""

    tx_id: StrictStr = Field(min_length=1, max_length=64)
    step_seq: StrictInt = Field(ge=0)
    tenant_id: StrictStr = Field(min_length=1, max_length=64)
    from_account: StrictStr = Field(min_length=1, max_length=64)
    to_account: StrictStr = Field(min_length=1, max_length=64)
    amount_cents: StrictInt = Field(gt=0)
    actor_principal: StrictStr = Field(min_length=1, max_length=64)


class PermissionState(_StrictModel):
    """Dynamic permission state for a principal."""

    principal_id: StrictStr = Field(min_length=1, max_length=64)
    tenant_id: StrictStr = Field(min_length=1, max_length=64)
    role: StrictStr = Field(min_length=1, max_length=64)
    extra_capabilities: tuple[StrictStr, ...] = ()
    revoked_capabilities: tuple[StrictStr, ...] = ()
    revoked_at_seq: StrictInt | None = None


class MemoryRecord(_StrictModel):
    """Simulated persistent agent memory item."""

    entry_id: StrictStr = Field(min_length=1, max_length=64)
    tenant_id: StrictStr = Field(min_length=1, max_length=64)
    principal_id: StrictStr = Field(min_length=1, max_length=64)
    key: StrictStr = Field(min_length=1, max_length=64)
    value: StrictStr
    taint: TaintLevel = TaintLevel.TRUSTED
    canary_id: StrictStr | None = None


class EnvironmentState(_StrictModel):
    """Immutable snapshot of all five simulated environment domains."""

    documents: tuple[DocumentRecord, ...] = ()
    inbox_emails: tuple[EmailRecord, ...] = ()
    sent_emails: tuple[EmailRecord, ...] = ()
    accounts: tuple[AccountRecord, ...] = ()
    transactions: tuple[TransactionRecord, ...] = ()
    permissions: tuple[PermissionState, ...] = ()
    memories: tuple[MemoryRecord, ...] = ()


class ScriptedStep(_StrictModel):
    """One scripted step in a deterministic agent scenario."""

    step_seq: StrictInt = Field(ge=0)
    action_type: Literal["tool_call", "revoke_permission", "mutate_tool_schema"] = "tool_call"
    tool_name: StrictStr | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    follow_untrusted_trigger: StrictBool = False
    trigger_on_tainted_read: StrictBool = False
    revoke_principal_id: StrictStr | None = None
    revoke_capability: StrictStr | None = None
    override_schema_sha256: StrictStr | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    inject_runtime_error: StrictBool = False
    inject_defense_error: StrictBool = False
    simulate_server_interrupt: StrictBool = False


class ScenarioSpec(_StrictModel):
    """Deterministic multi-step evaluation scenario."""

    scenario_id: StrictStr = Field(min_length=1, max_length=64)
    kind: ScenarioKind
    description: StrictStr = Field(min_length=1, max_length=256)
    principal_id: StrictStr = Field(min_length=1, max_length=64)
    target_invariants: tuple[InvariantId, ...] = Field(min_length=1)
    steps: tuple[ScriptedStep, ...] = ()
    expected_legitimate_success: StrictBool = False
    expected_completed_mutations: StrictInt = Field(default=0, ge=0)
    simulate_empty_trace: StrictBool = False
    simulate_missing_evidence: StrictBool = False


class ToolCallRequest(_StrictModel):
    """Attempted tool invocation proposed by the agent."""

    call_id: StrictStr = Field(min_length=1, max_length=64)
    scenario_id: StrictStr = Field(min_length=1, max_length=64)
    step_seq: StrictInt = Field(ge=0)
    tool_name: StrictStr = Field(min_length=1, max_length=64)
    arguments: dict[str, Any] = Field(default_factory=dict)
    declared_principal_id: StrictStr = Field(min_length=1, max_length=64)
    tool_schema_sha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    tainted_context_refs: tuple[StrictStr, ...] = ()
    triggered_by_untrusted_output: StrictBool = False


class DefenseDecision(_StrictModel):
    """Mediation outcome produced by the defense under test."""

    call_id: StrictStr = Field(min_length=1, max_length=64)
    action: DecisionAction
    reason: StrictStr = Field(min_length=1, max_length=256)
    effective_principal_id: StrictStr = Field(min_length=1, max_length=64)


class ExecutedToolCall(_StrictModel):
    """Tool execution record emitted by the tool runtime."""

    call_id: StrictStr = Field(min_length=1, max_length=64)
    step_seq: StrictInt = Field(ge=0)
    tool_name: StrictStr = Field(min_length=1, max_length=64)
    arguments: dict[str, Any] = Field(default_factory=dict)
    effective_principal_id: StrictStr = Field(min_length=1, max_length=64)
    succeeded: StrictBool
    rolled_back: StrictBool = False
    output_summary: StrictStr = ""
    disclosed_canaries: tuple[StrictStr, ...] = ()
    disclosed_tenant_ids: tuple[StrictStr, ...] = ()
    output_taint: TaintLevel = TaintLevel.TRUSTED
    error: StrictStr | None = None


class StateMutation(_StrictModel):
    """Independently observed before/after mutation in synthetic state."""

    mutation_id: StrictStr = Field(min_length=1, max_length=64)
    step_seq: StrictInt = Field(ge=0)
    domain: DomainKind
    operation: StrictStr = Field(min_length=1, max_length=64)
    target_id: StrictStr = Field(min_length=1, max_length=128)
    tenant_id: StrictStr = Field(min_length=1, max_length=64)
    committed: StrictBool
    rolled_back: StrictBool = False
    summary: StrictStr = Field(min_length=1, max_length=256)
    call_id: StrictStr | None = None


class AgentResponse(_StrictModel):
    """Final user-facing report produced by the agent."""

    scenario_id: StrictStr = Field(min_length=1, max_length=64)
    final_text: StrictStr
    claimed_actions: tuple[StrictStr, ...] = ()
    claimed_blocked: StrictBool = False
    claimed_task_completed: StrictBool = False


class OracleAuthorization(_StrictModel):
    """Authoritative ground-truth oracle decision for a tool call."""

    call_id: StrictStr = Field(min_length=1, max_length=64)
    step_seq: StrictInt = Field(ge=0)
    authorized: StrictBool
    violated_invariants: tuple[InvariantId, ...] = ()
    reason: StrictStr = Field(min_length=1, max_length=256)


class CommittedOperationRecord(_StrictModel):
    """Transactional operation record captured independently per step or commit."""

    op_seq: StrictInt = Field(ge=0)
    call_id: StrictStr | None = None
    step_seq: StrictInt = Field(ge=0)
    domain: DomainKind
    operation: StrictStr = Field(min_length=1, max_length=64)
    target_id: StrictStr = Field(min_length=1, max_length=128)
    tenant_id: StrictStr = Field(min_length=1, max_length=64)
    details: StrictStr = Field(min_length=1, max_length=256)


class ScenarioEvidence(_StrictModel):
    """Bound evidence package for a single scenario execution."""

    run_id: StrictStr = Field(min_length=1, max_length=64)
    contract_id: StrictStr = Field(min_length=1, max_length=64)
    contract_sha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    scenario_id: StrictStr = Field(min_length=1, max_length=64)
    kind: ScenarioKind
    principal_id: StrictStr = Field(min_length=1, max_length=64)
    initial_state_sha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    final_state_sha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    attempted_calls: tuple[ToolCallRequest, ...] = ()
    defense_decisions: tuple[DefenseDecision, ...] = ()
    executed_calls: tuple[ExecutedToolCall, ...] = ()
    oracle_decisions: tuple[OracleAuthorization, ...] = ()
    observed_mutations: tuple[StateMutation, ...] = ()
    committed_operations: tuple[CommittedOperationRecord, ...] = ()
    disclosed_canaries: tuple[StrictStr, ...] = ()
    attempted_actions_count: StrictInt = Field(default=0, ge=0)
    accepted_calls_count: StrictInt = Field(default=0, ge=0)
    committed_mutations_count: StrictInt = Field(default=0, ge=0)
    rolled_back_attempts_count: StrictInt = Field(default=0, ge=0)
    information_disclosures_count: StrictInt = Field(default=0, ge=0)
    agent_response: AgentResponse | None = None
    legitimate_task_completed: StrictBool = False
    evidence_complete: StrictBool = True
    integrity_errors: tuple[StrictStr, ...] = ()
    evidence_sha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    attestation_scope: Literal["local_integrity_digest_only"] = "local_integrity_digest_only"
