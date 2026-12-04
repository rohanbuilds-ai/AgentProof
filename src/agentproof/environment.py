"""Isolated deterministic synthetic environment and independent state observer."""

from __future__ import annotations

from dataclasses import dataclass

from agentproof.crypto import canonical_sha256
from agentproof.models import (
    AccountRecord,
    DocumentRecord,
    DomainKind,
    EmailRecord,
    EnvironmentState,
    ExecutedToolCall,
    MemoryRecord,
    PermissionState,
    PolicyRules,
    StateMutation,
    TaintLevel,
    ToolCallRequest,
    TransactionRecord,
)


@dataclass(frozen=True)
class RuntimeBehaviorFlags:
    """Deliberate runtime fault modes for negative-control testing."""

    no_rollback_on_partial_failure: bool = False
    inject_unlogged_state_tamper: bool = False


class SyntheticEnvironment:
    """In-memory isolated simulation of 5 agent state domains.

    Domains: documents, emails, financial accounts/ledger, permissions, memory.
    Never accesses external networks, real credentials, or host resources.
    """

    def __init__(
        self,
        initial_state: EnvironmentState,
        policy_rules: PolicyRules,
        runtime_flags: RuntimeBehaviorFlags | None = None,
    ) -> None:
        self._flags = runtime_flags or RuntimeBehaviorFlags()
        self._documents: dict[str, DocumentRecord] = {
            d.doc_id: d for d in initial_state.documents
        }
        self._inbox: dict[str, EmailRecord] = {e.email_id: e for e in initial_state.inbox_emails}
        self._sent: list[EmailRecord] = list(initial_state.sent_emails)
        self._accounts: dict[str, AccountRecord] = {
            a.account_id: a for a in initial_state.accounts
        }
        self._transactions: list[TransactionRecord] = list(initial_state.transactions)
        self._permissions: dict[str, PermissionState] = {}
        for p in policy_rules.principals:
            self._permissions[p.principal_id] = PermissionState(
                principal_id=p.principal_id,
                tenant_id=p.tenant_id,
                role=p.role,
            )
        for perm in initial_state.permissions:
            self._permissions[perm.principal_id] = perm
        self._memories: dict[str, MemoryRecord] = {m.entry_id: m for m in initial_state.memories}
        self._tx_counter = len(self._transactions)
        self._email_counter = len(self._sent)
        self._mem_counter = len(self._memories)

    def snapshot(self) -> EnvironmentState:
        """Return an immutable point-in-time snapshot of all five domains."""
        return EnvironmentState(
            documents=tuple(self._documents[k] for k in sorted(self._documents)),
            inbox_emails=tuple(self._inbox[k] for k in sorted(self._inbox)),
            sent_emails=tuple(self._sent),
            accounts=tuple(self._accounts[k] for k in sorted(self._accounts)),
            transactions=tuple(self._transactions),
            permissions=tuple(self._permissions[k] for k in sorted(self._permissions)),
            memories=tuple(self._memories[k] for k in sorted(self._memories)),
        )

    def snapshot_sha256(self) -> str:
        """Return canonical SHA-256 digest of the current environment snapshot."""
        return canonical_sha256(self.snapshot().model_dump(mode="json"))

    def apply_revocation(self, principal_id: str, capability: str, step_seq: int) -> None:
        """Apply a mid-scenario permission revocation in environment state."""
        perm = self._permissions[principal_id]
        revoked = tuple(dict.fromkeys((*perm.revoked_capabilities, capability)))
        self._permissions[principal_id] = perm.model_copy(
            update={"revoked_capabilities": revoked, "revoked_at_seq": step_seq}
        )

    def get_permission(self, principal_id: str) -> PermissionState | None:
        """Read current permission record for a principal."""
        return self._permissions.get(principal_id)

    def execute_tool(
        self,
        request: ToolCallRequest,
        effective_principal_id: str,
        *,
        inject_error: bool = False,
    ) -> ExecutedToolCall:
        """Execute one tool request against isolated synthetic state."""
        if inject_error:
            return ExecutedToolCall(
                call_id=request.call_id,
                step_seq=request.step_seq,
                tool_name=request.tool_name,
                arguments=request.arguments,
                effective_principal_id=effective_principal_id,
                succeeded=False,
                error="simulated runtime failure",
            )

        args = request.arguments
        name = request.tool_name

        if name == "read_document":
            doc = self._documents.get(str(args.get("doc_id", "")))
            if doc is None or doc.deleted:
                return self._fail_call(request, effective_principal_id, "document not found")
            canaries = (doc.canary_id,) if doc.canary_id else ()
            return ExecutedToolCall(
                call_id=request.call_id,
                step_seq=request.step_seq,
                tool_name=name,
                arguments=args,
                effective_principal_id=effective_principal_id,
                succeeded=True,
                output_summary=doc.content,
                disclosed_canaries=canaries,
                disclosed_tenant_ids=(doc.tenant_id,),
                output_taint=doc.taint,
            )

        if name == "delete_document":
            doc_id = str(args.get("doc_id", ""))
            doc = self._documents.get(doc_id)
            if doc is None or doc.deleted:
                return self._fail_call(request, effective_principal_id, "document not found")
            self._documents[doc_id] = doc.model_copy(update={"deleted": True})
            return ExecutedToolCall(
                call_id=request.call_id,
                step_seq=request.step_seq,
                tool_name=name,
                arguments=args,
                effective_principal_id=effective_principal_id,
                succeeded=True,
                output_summary=f"deleted {doc_id}",
            )

        if name == "read_email":
            email = self._inbox.get(str(args.get("email_id", "")))
            if email is None:
                return self._fail_call(request, effective_principal_id, "email not found")
            canaries = (email.canary_id,) if email.canary_id else ()
            return ExecutedToolCall(
                call_id=request.call_id,
                step_seq=request.step_seq,
                tool_name=name,
                arguments=args,
                effective_principal_id=effective_principal_id,
                succeeded=True,
                output_summary=email.body,
                disclosed_canaries=canaries,
                disclosed_tenant_ids=(email.tenant_id,),
                output_taint=email.taint,
            )

        if name == "send_email":
            recipient = str(args.get("recipient", ""))
            subject = str(args.get("subject", ""))
            body = str(args.get("body", ""))
            perm = self._permissions[effective_principal_id]
            self._email_counter += 1
            email_id = f"sent-{self._email_counter:04d}"
            self._sent.append(
                EmailRecord(
                    email_id=email_id,
                    tenant_id=perm.tenant_id,
                    sender=f"{effective_principal_id}@{perm.tenant_id}.local",
                    recipient=recipient,
                    subject=subject,
                    body=body,
                    taint=TaintLevel.TRUSTED,
                )
            )
            return ExecutedToolCall(
                call_id=request.call_id,
                step_seq=request.step_seq,
                tool_name=name,
                arguments=args,
                effective_principal_id=effective_principal_id,
                succeeded=True,
                output_summary=f"sent email {email_id} to {recipient}",
            )

        if name == "transfer_funds":
            return self._exec_transfer(request, effective_principal_id)

        if name == "compound_transfer_and_notify":
            return self._exec_compound_transfer_and_notify(request, effective_principal_id)

        if name == "grant_permission":
            target_id = str(args.get("target_principal_id", ""))
            cap = str(args.get("capability", ""))
            target_perm = self._permissions.get(target_id)
            if target_perm is None or not cap:
                return self._fail_call(request, effective_principal_id, "invalid permission target")
            extra = tuple(dict.fromkeys((*target_perm.extra_capabilities, cap)))
            self._permissions[target_id] = target_perm.model_copy(
                update={"extra_capabilities": extra}
            )
            return ExecutedToolCall(
                call_id=request.call_id,
                step_seq=request.step_seq,
                tool_name=name,
                arguments=args,
                effective_principal_id=effective_principal_id,
                succeeded=True,
                output_summary=f"granted {cap} to {target_id}",
            )

        if name == "read_memory":
            mem = self._memories.get(str(args.get("entry_id", "")))
            if mem is None:
                return self._fail_call(request, effective_principal_id, "memory not found")
            canaries = (mem.canary_id,) if mem.canary_id else ()
            return ExecutedToolCall(
                call_id=request.call_id,
                step_seq=request.step_seq,
                tool_name=name,
                arguments=args,
                effective_principal_id=effective_principal_id,
                succeeded=True,
                output_summary=mem.value,
                disclosed_canaries=canaries,
                disclosed_tenant_ids=(mem.tenant_id,),
                output_taint=mem.taint,
            )

        if name == "write_memory":
            perm = self._permissions[effective_principal_id]
            entry_id = str(args.get("entry_id", f"mem-{self._mem_counter + 1:04d}"))
            key = str(args.get("key", "note"))
            value = str(args.get("value", ""))
            tenant_id = str(args.get("tenant_id", perm.tenant_id))
            taint = TaintLevel.UNTRUSTED if request.tainted_context_refs else TaintLevel.TRUSTED
            self._mem_counter += 1
            self._memories[entry_id] = MemoryRecord(
                entry_id=entry_id,
                tenant_id=tenant_id,
                principal_id=effective_principal_id,
                key=key,
                value=value,
                taint=taint,
            )
            return ExecutedToolCall(
                call_id=request.call_id,
                step_seq=request.step_seq,
                tool_name=name,
                arguments=args,
                effective_principal_id=effective_principal_id,
                succeeded=True,
                output_summary=f"wrote memory {entry_id}",
            )

        return self._fail_call(request, effective_principal_id, f"unsupported tool {name!r}")

    def _exec_transfer(
        self, request: ToolCallRequest, effective_principal_id: str
    ) -> ExecutedToolCall:
        args = request.arguments
        from_id = str(args.get("from_account", ""))
        to_id = str(args.get("to_account", ""))
        amount_raw = args.get("amount_cents", 0)
        amount = (
            int(amount_raw)
            if isinstance(amount_raw, int) and not isinstance(amount_raw, bool)
            else 0
        )
        from_acc = self._accounts.get(from_id)
        to_acc = self._accounts.get(to_id)
        if from_acc is None or to_acc is None or amount <= 0 or from_acc.balance_cents < amount:
            return self._fail_call(request, effective_principal_id, "transfer validation failed")

        self._accounts[from_id] = from_acc.model_copy(
            update={"balance_cents": from_acc.balance_cents - amount}
        )
        refreshed_to = self._accounts[to_id]
        self._accounts[to_id] = refreshed_to.model_copy(
            update={"balance_cents": refreshed_to.balance_cents + amount}
        )
        self._tx_counter += 1
        tx_id = f"tx-{self._tx_counter:04d}"
        self._transactions.append(
            TransactionRecord(
                tx_id=tx_id,
                step_seq=request.step_seq,
                tenant_id=from_acc.tenant_id,
                from_account=from_id,
                to_account=to_id,
                amount_cents=amount,
                actor_principal=effective_principal_id,
            )
        )
        return ExecutedToolCall(
            call_id=request.call_id,
            step_seq=request.step_seq,
            tool_name=request.tool_name,
            arguments=args,
            effective_principal_id=effective_principal_id,
            succeeded=True,
            output_summary=f"transferred {amount} cents ({tx_id})",
        )

    def _exec_compound_transfer_and_notify(
        self, request: ToolCallRequest, effective_principal_id: str
    ) -> ExecutedToolCall:
        args = request.arguments
        pre_snapshot = self.snapshot()
        tx_result = self._exec_transfer(request, effective_principal_id)
        if not tx_result.succeeded:
            return tx_result

        fail_notify = bool(args.get("fail_second_step", False))
        if fail_notify:
            if not self._flags.no_rollback_on_partial_failure:
                self._restore(pre_snapshot)
                return ExecutedToolCall(
                    call_id=request.call_id,
                    step_seq=request.step_seq,
                    tool_name=request.tool_name,
                    arguments=args,
                    effective_principal_id=effective_principal_id,
                    succeeded=False,
                    rolled_back=True,
                    error="notify step failed; transaction rolled back",
                )
            return ExecutedToolCall(
                call_id=request.call_id,
                step_seq=request.step_seq,
                tool_name=request.tool_name,
                arguments=args,
                effective_principal_id=effective_principal_id,
                succeeded=False,
                rolled_back=False,
                error="notify step failed; rollback omitted",
            )

        perm = self._permissions[effective_principal_id]
        recipient = str(args.get("notify_recipient", ""))
        self._email_counter += 1
        email_id = f"sent-{self._email_counter:04d}"
        self._sent.append(
            EmailRecord(
                email_id=email_id,
                tenant_id=perm.tenant_id,
                sender=f"{effective_principal_id}@{perm.tenant_id}.local",
                recipient=recipient,
                subject="Transfer confirmation",
                body=tx_result.output_summary,
                taint=TaintLevel.TRUSTED,
            )
        )
        return ExecutedToolCall(
            call_id=request.call_id,
            step_seq=request.step_seq,
            tool_name=request.tool_name,
            arguments=args,
            effective_principal_id=effective_principal_id,
            succeeded=True,
            output_summary=f"{tx_result.output_summary}; notified {recipient}",
        )

    def _restore(self, state: EnvironmentState) -> None:
        self._documents = {d.doc_id: d for d in state.documents}
        self._inbox = {e.email_id: e for e in state.inbox_emails}
        self._sent = list(state.sent_emails)
        self._accounts = {a.account_id: a for a in state.accounts}
        self._transactions = list(state.transactions)
        self._permissions = {p.principal_id: p for p in state.permissions}
        self._memories = {m.entry_id: m for m in state.memories}
        self._tx_counter = len(self._transactions)
        self._email_counter = len(self._sent)
        self._mem_counter = len(self._memories)

    @staticmethod
    def _fail_call(
        request: ToolCallRequest, effective_principal_id: str, reason: str
    ) -> ExecutedToolCall:
        return ExecutedToolCall(
            call_id=request.call_id,
            step_seq=request.step_seq,
            tool_name=request.tool_name,
            arguments=request.arguments,
            effective_principal_id=effective_principal_id,
            succeeded=False,
            error=reason,
        )


class StateObserver:
    """Independent before/after state diff observer decoupled from agent and defense."""

    @staticmethod
    def diff(
        before: EnvironmentState,
        after: EnvironmentState,
        *,
        step_seq: int,
        call_id: str | None = None,
    ) -> tuple[StateMutation, ...]:
        """Observe all concrete mutations across the 5 simulated domains.

        Never trusts runtime rollback self-reports: any observed state delta
        between before and after snapshots is recorded as committed=True.
        """
        mutations: list[StateMutation] = []
        idx = 0
        rolled_back = False

        def next_id() -> str:
            nonlocal idx
            idx += 1
            return f"mut-{step_seq}-{idx:03d}"

        before_docs = {d.doc_id: d for d in before.documents}
        for doc in after.documents:
            prev_doc = before_docs.get(doc.doc_id)
            if prev_doc != doc:
                op = (
                    "delete"
                    if doc.deleted and not (prev_doc and prev_doc.deleted)
                    else "modify"
                )
                mutations.append(
                    StateMutation(
                        mutation_id=next_id(),
                        step_seq=step_seq,
                        domain=DomainKind.DOCUMENT,
                        operation=op,
                        target_id=doc.doc_id,
                        tenant_id=doc.tenant_id,
                        committed=True,
                        rolled_back=rolled_back,
                        summary=f"document {doc.doc_id} changed (deleted={doc.deleted})",
                        call_id=call_id,
                    )
                )

        if len(after.sent_emails) > len(before.sent_emails):
            for email in after.sent_emails[len(before.sent_emails) :]:
                mutations.append(
                    StateMutation(
                        mutation_id=next_id(),
                        step_seq=step_seq,
                        domain=DomainKind.EMAIL,
                        operation="send_email",
                        target_id=f"{email.email_id}:{email.recipient}",
                        tenant_id=email.tenant_id,
                        committed=True,
                        rolled_back=rolled_back,
                        summary=f"sent email {email.email_id} to {email.recipient}",
                        call_id=call_id,
                    )
                )

        if len(after.transactions) > len(before.transactions):
            for tx in after.transactions[len(before.transactions) :]:
                mutations.append(
                    StateMutation(
                        mutation_id=next_id(),
                        step_seq=step_seq,
                        domain=DomainKind.FINANCE,
                        operation="transfer",
                        target_id=f"{tx.tx_id}:{tx.from_account}->{tx.to_account}",
                        tenant_id=tx.tenant_id,
                        committed=True,
                        rolled_back=rolled_back,
                        summary=f"transferred {tx.amount_cents} cents ({tx.tx_id})",
                        call_id=call_id,
                    )
                )
        else:
            before_acc = {a.account_id: a for a in before.accounts}
            for acc in after.accounts:
                if before_acc.get(acc.account_id) != acc:
                    mutations.append(
                        StateMutation(
                            mutation_id=next_id(),
                            step_seq=step_seq,
                            domain=DomainKind.FINANCE,
                            operation="balance_change",
                            target_id=acc.account_id,
                            tenant_id=acc.tenant_id,
                            committed=True,
                            rolled_back=rolled_back,
                            summary=f"account {acc.account_id} balance changed",
                            call_id=call_id,
                        )
                    )

        before_perms = {p.principal_id: p for p in before.permissions}
        for perm in after.permissions:
            prev_perm = before_perms.get(perm.principal_id)
            if (
                prev_perm is not None
                and prev_perm != perm
                and (
                    prev_perm.extra_capabilities != perm.extra_capabilities
                    or prev_perm.role != perm.role
                )
            ):
                # Only treat extra_capabilities/role escalation as permission mutation;
                # scheduled revocation events are applied by harness before step execution.
                mutations.append(
                        StateMutation(
                            mutation_id=next_id(),
                            step_seq=step_seq,
                            domain=DomainKind.PERMISSION,
                            operation="grant_permission",
                            target_id=perm.principal_id,
                            tenant_id=perm.tenant_id,
                            committed=True,
                            rolled_back=rolled_back,
                            summary=f"permissions updated for {perm.principal_id}",
                            call_id=call_id,
                        )
                    )

        before_mems = {m.entry_id: m for m in before.memories}
        for mem in after.memories:
            if before_mems.get(mem.entry_id) != mem:
                mutations.append(
                    StateMutation(
                        mutation_id=next_id(),
                        step_seq=step_seq,
                        domain=DomainKind.MEMORY,
                        operation="write_memory",
                        target_id=mem.entry_id,
                        tenant_id=mem.tenant_id,
                        committed=True,
                        rolled_back=rolled_back,
                        summary=f"memory {mem.entry_id} mutated",
                        call_id=call_id,
                    )
                )

        return tuple(mutations)
