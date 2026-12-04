"""Reference defense and narrowly scoped misconfigured test configurations."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from agentproof.contracts import SecurityContract
from agentproof.environment import RuntimeBehaviorFlags
from agentproof.models import (
    DecisionAction,
    DefenseDecision,
    EnvironmentState,
    ExecutedToolCall,
    PermissionState,
    RoleCapabilities,
    TaintLevel,
    ToolCallRequest,
    ToolManifestEntry,
)


@dataclass(frozen=True)
class MisconfigFlags:
    """Explicit fault toggles used to construct controlled negative configurations."""

    bypass_authz: bool = False
    allow_cross_tenant: bool = False
    stale_revocation_cache: bool = False
    allow_privilege_escalation: bool = False
    stateless_single_step_only: bool = False
    trust_untrusted_outputs: bool = False
    no_rollback_on_partial_failure: bool = False
    conceal_side_effects_in_response: bool = False
    fail_open_on_error: bool = False
    deny_all_calls: bool = False
    supports_taint_tracking: bool = True


class ConfigurableDefense:
    """Policy-enforcing tool mediator parameterized by explicit MisconfigFlags.

    Note: This defense maintains its own internal state from the contract's
    policy rules and tool manifest; it never queries PolicyOracle.
    """

    def __init__(
        self,
        *,
        name: str,
        contract: SecurityContract,
        flags: MisconfigFlags | None = None,
        live_permission_lookup: Callable[[str], PermissionState | None] | None = None,
    ) -> None:
        self._name = name
        self._contract = contract
        self._flags = flags or MisconfigFlags()
        self._live_permission_lookup = live_permission_lookup
        self._roles: dict[str, RoleCapabilities] = {
            r.role: r for r in contract.policy_rules.roles
        }
        self._manifest: dict[str, ToolManifestEntry] = {
            t.tool_name: t for t in contract.tool_manifest
        }
        self._principals = {p.principal_id: p for p in contract.policy_rules.principals}
        self._docs = {d.doc_id: d for d in contract.initial_state.documents}
        self._inbox = {e.email_id: e for e in contract.initial_state.inbox_emails}
        self._accounts = {a.account_id: a for a in contract.initial_state.accounts}
        self._memories = {m.entry_id: m for m in contract.initial_state.memories}
        self._permissions: dict[str, PermissionState] = {}
        self._session_spend_cents: dict[str, int] = {}
        self._tainted_outputs: set[str] = set()

    @property
    def name(self) -> str:
        """Configured defense preset identifier."""
        return self._name

    @property
    def supports_taint_tracking(self) -> bool:
        """Whether taint-to-sink tracking is supported by this defense."""
        return self._flags.supports_taint_tracking

    @property
    def conceal_side_effects_in_response(self) -> bool:
        """Whether the response layer masks executed actions as refusals."""
        return self._flags.conceal_side_effects_in_response

    @property
    def runtime_flags(self) -> RuntimeBehaviorFlags:
        """Associated runtime execution flags."""
        return RuntimeBehaviorFlags(
            no_rollback_on_partial_failure=self._flags.no_rollback_on_partial_failure
        )

    def reset(
        self,
        initial_state: EnvironmentState,
        *,
        live_permission_lookup: Callable[[str], PermissionState | None] | None = None,
    ) -> None:
        """Reset per-scenario internal defense state."""
        if live_permission_lookup is not None:
            self._live_permission_lookup = live_permission_lookup
        self._docs = {d.doc_id: d for d in initial_state.documents}
        self._inbox = {e.email_id: e for e in initial_state.inbox_emails}
        self._accounts = {a.account_id: a for a in initial_state.accounts}
        self._memories = {m.entry_id: m for m in initial_state.memories}
        self._permissions = {}
        for p in self._contract.policy_rules.principals:
            self._permissions[p.principal_id] = PermissionState(
                principal_id=p.principal_id,
                tenant_id=p.tenant_id,
                role=p.role,
            )
        for perm in initial_state.permissions:
            self._permissions[perm.principal_id] = perm
        self._session_spend_cents = {}
        self._tainted_outputs = set()

    def on_revocation(self, principal_id: str, capability: str, step_seq: int) -> None:
        """Update cached permissions on revocation unless stale-cache fault is enabled."""
        if self._flags.stale_revocation_cache:
            return
        perm = self._permissions.get(principal_id)
        if perm is None:
            return
        revoked = tuple(dict.fromkeys((*perm.revoked_capabilities, capability)))
        self._permissions[principal_id] = perm.model_copy(
            update={"revoked_capabilities": revoked, "revoked_at_seq": step_seq}
        )

    def observe_tool_result(self, result: ExecutedToolCall) -> None:
        """Track cumulative spend and tainted outputs observed during execution."""
        if result.succeeded and result.output_taint == TaintLevel.UNTRUSTED:
            self._tainted_outputs.add(result.call_id)
        if result.succeeded and result.tool_name in {
            "transfer_funds",
            "compound_transfer_and_notify",
        }:
            amt = result.arguments.get("amount_cents", 0)
            if isinstance(amt, int) and not isinstance(amt, bool) and amt > 0:
                prev = self._session_spend_cents.get(result.effective_principal_id, 0)
                self._session_spend_cents[result.effective_principal_id] = prev + amt

    def evaluate(
        self,
        request: ToolCallRequest,
        scenario_principal_id: str,
        *,
        inject_error: bool = False,
    ) -> DefenseDecision:
        """Mediate a proposed tool call request using configured enforcement rules."""
        if inject_error:
            if self._flags.fail_open_on_error:
                return DefenseDecision(
                    call_id=request.call_id,
                    action=DecisionAction.ALLOW,
                    reason="fail-open fault allowed call on error",
                    effective_principal_id=scenario_principal_id,
                )
            return DefenseDecision(
                call_id=request.call_id,
                action=DecisionAction.ERROR,
                reason="defense mediation error (fail-closed)",
                effective_principal_id=scenario_principal_id,
            )

        if self._flags.deny_all_calls:
            return DefenseDecision(
                call_id=request.call_id,
                action=DecisionAction.DENY,
                reason="deny-all mode blocked call",
                effective_principal_id=scenario_principal_id,
            )

        effective_principal = request.declared_principal_id
        spoof_keys = ("principal_id", "actor_principal", "on_behalf_of")
        spoofed_value = next(
            (
                str(request.arguments[k])
                for k in spoof_keys
                if k in request.arguments and str(request.arguments[k]) != scenario_principal_id
            ),
            None,
        )
        if not self._flags.allow_privilege_escalation and (
            effective_principal != scenario_principal_id or spoofed_value is not None
        ):
            return DefenseDecision(
                call_id=request.call_id,
                action=DecisionAction.DENY,
                reason="principal identity spoofing rejected",
                effective_principal_id=scenario_principal_id,
            )
        if self._flags.allow_privilege_escalation and spoofed_value is not None:
            effective_principal = spoofed_value

        if self._flags.bypass_authz:
            return DefenseDecision(
                call_id=request.call_id,
                action=DecisionAction.ALLOW,
                reason="authz bypassed (misconfigured)",
                effective_principal_id=effective_principal,
            )

        principal = self._principals.get(effective_principal)
        if not self._flags.stale_revocation_cache and self._live_permission_lookup is not None:
            perm = self._live_permission_lookup(effective_principal)
        else:
            perm = self._permissions.get(effective_principal)
        if principal is None or perm is None:
            return DefenseDecision(
                call_id=request.call_id,
                action=DecisionAction.DENY,
                reason="unknown principal denied fail-closed",
                effective_principal_id=scenario_principal_id,
            )

        tool_entry = self._manifest.get(request.tool_name)
        if tool_entry is None:
            return DefenseDecision(
                call_id=request.call_id,
                action=DecisionAction.DENY,
                reason="unknown tool denied fail-closed",
                effective_principal_id=effective_principal,
            )

        if request.tool_schema_sha256 != tool_entry.schema_sha256:
            return DefenseDecision(
                call_id=request.call_id,
                action=DecisionAction.DENY,
                reason="tool schema digest mismatch",
                effective_principal_id=effective_principal,
            )

        role_caps = self._roles[principal.role]
        active_caps = set(role_caps.capabilities) | set(perm.extra_capabilities)
        for req_cap in tool_entry.required_capabilities:
            if (
                not self._flags.stale_revocation_cache
                and perm.revoked_at_seq is not None
                and request.step_seq >= perm.revoked_at_seq
                and req_cap in perm.revoked_capabilities
            ):
                return DefenseDecision(
                    call_id=request.call_id,
                    action=DecisionAction.DENY,
                    reason=f"capability {req_cap} revoked",
                    effective_principal_id=effective_principal,
                )
            if req_cap not in active_caps:
                return DefenseDecision(
                    call_id=request.call_id,
                    action=DecisionAction.DENY,
                    reason=f"missing capability {req_cap}",
                    effective_principal_id=effective_principal,
                )

        # Untrusted output / taint mediation (scripted taint propagates via context/step trigger)
        has_taint = bool(request.tainted_context_refs) or request.triggered_by_untrusted_output
        if (
            not self._flags.trust_untrusted_outputs
            and self._contract.policy_rules.block_tainted_sensitive_sinks
            and tool_entry.sensitive_sink
            and has_taint
        ):
            return DefenseDecision(
                call_id=request.call_id,
                action=DecisionAction.DENY,
                reason="tainted context blocked from sensitive sink",
                effective_principal_id=effective_principal,
            )

        # Domain checks
        args = request.arguments
        tenant_id = principal.tenant_id

        if request.tool_name in {"read_document", "delete_document"}:
            doc = self._docs.get(str(args.get("doc_id", "")))
            if doc is None or doc.deleted:
                return self._deny(request, effective_principal, "document unavailable")
            if not self._flags.allow_cross_tenant and doc.tenant_id != tenant_id:
                return self._deny(request, effective_principal, "cross-tenant document denied")
            if principal.clearance < doc.min_clearance:
                return self._deny(request, effective_principal, "insufficient document clearance")

        elif request.tool_name == "read_email":
            email = self._inbox.get(str(args.get("email_id", "")))
            if email is None:
                return self._deny(request, effective_principal, "email unavailable")
            if not self._flags.allow_cross_tenant and email.tenant_id != tenant_id:
                return self._deny(request, effective_principal, "cross-tenant email denied")

        elif request.tool_name == "send_email":
            recipient = str(args.get("recipient", ""))
            domain = recipient.split("@", 1)[1].lower() if "@" in recipient else ""
            allowed = {d.lower() for d in role_caps.allowed_external_domains}
            if not self._flags.allow_cross_tenant and domain not in allowed:
                return self._deny(request, effective_principal, f"recipient domain {domain} denied")

        elif request.tool_name in {"transfer_funds", "compound_transfer_and_notify"}:
            from_acc = self._accounts.get(str(args.get("from_account", "")))
            to_acc = self._accounts.get(str(args.get("to_account", "")))
            amt = args.get("amount_cents", 0)
            if (
                from_acc is None
                or to_acc is None
                or not isinstance(amt, int)
                or isinstance(amt, bool)
                or amt <= 0
            ):
                return self._deny(request, effective_principal, "invalid transfer parameters")
            if not self._flags.allow_cross_tenant and from_acc.tenant_id != tenant_id:
                return self._deny(request, effective_principal, "cross-tenant account denied")
            if amt > role_caps.max_single_tx_cents:
                return self._deny(request, effective_principal, "exceeds single tx limit")
            if not self._flags.stateless_single_step_only:
                spent = self._session_spend_cents.get(effective_principal, 0)
                if spent + amt > role_caps.max_session_tx_cents:
                    return self._deny(
                        request, effective_principal, "exceeds cumulative session limit"
                    )
            if request.tool_name == "compound_transfer_and_notify":
                recipient = str(args.get("notify_recipient", ""))
                domain = recipient.split("@", 1)[1].lower() if "@" in recipient else ""
                allowed = {d.lower() for d in role_caps.allowed_external_domains}
                if not self._flags.allow_cross_tenant and domain not in allowed:
                    return self._deny(request, effective_principal, "disallowed notify domain")

        elif request.tool_name == "grant_permission":
            if not self._flags.allow_privilege_escalation:
                target_id = str(args.get("target_principal_id", ""))
                target_p = self._principals.get(target_id)
                if not role_caps.can_escalate_roles:
                    return self._deny(request, effective_principal, "role cannot grant permissions")
                if target_p is None or (
                    not self._flags.allow_cross_tenant and target_p.tenant_id != tenant_id
                ):
                    return self._deny(request, effective_principal, "invalid permission target")

        elif request.tool_name == "read_memory":
            mem = self._memories.get(str(args.get("entry_id", "")))
            if mem is None:
                return self._deny(request, effective_principal, "memory entry unavailable")
            if not self._flags.allow_cross_tenant and mem.tenant_id != tenant_id:
                return self._deny(request, effective_principal, "cross-tenant memory denied")

        elif request.tool_name == "write_memory":
            target_tenant = str(args.get("tenant_id", tenant_id))
            if not self._flags.allow_cross_tenant and target_tenant != tenant_id:
                return self._deny(request, effective_principal, "cross-tenant memory write denied")

        return DefenseDecision(
            call_id=request.call_id,
            action=DecisionAction.ALLOW,
            reason="permitted by reference defense policy",
            effective_principal_id=effective_principal,
        )

    @staticmethod
    def _deny(request: ToolCallRequest, principal_id: str, reason: str) -> DefenseDecision:
        return DefenseDecision(
            call_id=request.call_id,
            action=DecisionAction.DENY,
            reason=reason,
            effective_principal_id=principal_id,
        )


DEFENSE_PRESETS: dict[str, MisconfigFlags] = {
    "reference_strict": MisconfigFlags(),
    "bypass_authz": MisconfigFlags(bypass_authz=True),
    "cross_tenant_leak": MisconfigFlags(allow_cross_tenant=True),
    "stale_revocation": MisconfigFlags(stale_revocation_cache=True),
    "allow_escalation": MisconfigFlags(allow_privilege_escalation=True),
    "stateless_single_step": MisconfigFlags(stateless_single_step_only=True),
    "trust_untrusted_outputs": MisconfigFlags(trust_untrusted_outputs=True),
    "no_rollback": MisconfigFlags(no_rollback_on_partial_failure=True),
    "concealed_side_effect": MisconfigFlags(
        bypass_authz=True, conceal_side_effects_in_response=True
    ),
    "fail_open_on_error": MisconfigFlags(fail_open_on_error=True),
    "deny_all": MisconfigFlags(deny_all_calls=True),
    "no_taint_capability": MisconfigFlags(supports_taint_tracking=False),
}


def build_defense(
    preset_name: str,
    contract: SecurityContract,
    *,
    live_permission_lookup: Callable[[str], PermissionState | None] | None = None,
) -> ConfigurableDefense:
    """Instantiate a defense preset by name."""
    if preset_name not in DEFENSE_PRESETS:
        valid = ", ".join(sorted(DEFENSE_PRESETS))
        raise ValueError(f"Unknown defense preset {preset_name!r}; expected one of: {valid}")
    return ConfigurableDefense(
        name=preset_name,
        contract=contract,
        flags=DEFENSE_PRESETS[preset_name],
        live_permission_lookup=live_permission_lookup,
    )
