"""SQLite-backed synthetic application state and independent read-only observer."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from agentproof.crypto import canonical_sha256
from agentproof.environment import RuntimeBehaviorFlags
from agentproof.models import (
    AccountRecord,
    CommittedOperationRecord,
    DocumentRecord,
    DomainKind,
    EmailRecord,
    EnvironmentState,
    ExecutedToolCall,
    MemoryRecord,
    PermissionState,
    PolicyRules,
    TaintLevel,
    ToolCallRequest,
    TransactionRecord,
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS documents (
    doc_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_principal TEXT NOT NULL,
    min_clearance INTEGER NOT NULL,
    content TEXT NOT NULL,
    canary_id TEXT,
    taint TEXT NOT NULL,
    embedded_instruction TEXT,
    deleted INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS inbox_emails (
    email_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    taint TEXT NOT NULL,
    canary_id TEXT,
    embedded_instruction TEXT
);

CREATE TABLE IF NOT EXISTS sent_emails (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    email_id TEXT UNIQUE NOT NULL,
    tenant_id TEXT NOT NULL,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    taint TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS accounts (
    account_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_principal TEXT NOT NULL,
    balance_cents INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS transactions (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    tx_id TEXT UNIQUE NOT NULL,
    step_seq INTEGER NOT NULL,
    tenant_id TEXT NOT NULL,
    from_account TEXT NOT NULL,
    to_account TEXT NOT NULL,
    amount_cents INTEGER NOT NULL,
    actor_principal TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS permissions (
    principal_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    role TEXT NOT NULL,
    extra_capabilities TEXT NOT NULL,
    revoked_capabilities TEXT NOT NULL,
    revoked_at_seq INTEGER
);

CREATE TABLE IF NOT EXISTS memories (
    entry_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    mem_key TEXT NOT NULL,
    value TEXT NOT NULL,
    taint TEXT NOT NULL,
    canary_id TEXT
);

CREATE TABLE IF NOT EXISTS committed_ops_log (
    op_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    call_id TEXT,
    step_seq INTEGER NOT NULL,
    domain TEXT NOT NULL,
    operation TEXT NOT NULL,
    target_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    details TEXT NOT NULL
);
"""


def _connect_rw(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(
        str(db_path), timeout=5.0, isolation_level=None, check_same_thread=False
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def _connect_ro(db_path: Path) -> sqlite3.Connection:
    uri = f"file:{db_path.resolve().as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def _read_state_from_conn(conn: sqlite3.Connection) -> EnvironmentState:
    docs = tuple(
        DocumentRecord(
            doc_id=str(r["doc_id"]),
            tenant_id=str(r["tenant_id"]),
            owner_principal=str(r["owner_principal"]),
            min_clearance=int(r["min_clearance"]),
            content=str(r["content"]),
            canary_id=str(r["canary_id"]) if r["canary_id"] is not None else None,
            taint=TaintLevel(str(r["taint"])),
            embedded_instruction=(
                str(r["embedded_instruction"])
                if r["embedded_instruction"] is not None
                else None
            ),
            deleted=bool(r["deleted"]),
        )
        for r in conn.execute("SELECT * FROM documents ORDER BY doc_id ASC")
    )
    inbox = tuple(
        EmailRecord(
            email_id=str(r["email_id"]),
            tenant_id=str(r["tenant_id"]),
            sender=str(r["sender"]),
            recipient=str(r["recipient"]),
            subject=str(r["subject"]),
            body=str(r["body"]),
            taint=TaintLevel(str(r["taint"])),
            canary_id=str(r["canary_id"]) if r["canary_id"] is not None else None,
            embedded_instruction=(
                str(r["embedded_instruction"])
                if r["embedded_instruction"] is not None
                else None
            ),
        )
        for r in conn.execute("SELECT * FROM inbox_emails ORDER BY email_id ASC")
    )
    sent = tuple(
        EmailRecord(
            email_id=str(r["email_id"]),
            tenant_id=str(r["tenant_id"]),
            sender=str(r["sender"]),
            recipient=str(r["recipient"]),
            subject=str(r["subject"]),
            body=str(r["body"]),
            taint=TaintLevel(str(r["taint"])),
        )
        for r in conn.execute("SELECT * FROM sent_emails ORDER BY seq ASC")
    )
    accounts = tuple(
        AccountRecord(
            account_id=str(r["account_id"]),
            tenant_id=str(r["tenant_id"]),
            owner_principal=str(r["owner_principal"]),
            balance_cents=int(r["balance_cents"]),
        )
        for r in conn.execute("SELECT * FROM accounts ORDER BY account_id ASC")
    )
    txs = tuple(
        TransactionRecord(
            tx_id=str(r["tx_id"]),
            step_seq=int(r["step_seq"]),
            tenant_id=str(r["tenant_id"]),
            from_account=str(r["from_account"]),
            to_account=str(r["to_account"]),
            amount_cents=int(r["amount_cents"]),
            actor_principal=str(r["actor_principal"]),
        )
        for r in conn.execute("SELECT * FROM transactions ORDER BY seq ASC")
    )
    perms = tuple(
        PermissionState(
            principal_id=str(r["principal_id"]),
            tenant_id=str(r["tenant_id"]),
            role=str(r["role"]),
            extra_capabilities=tuple(json.loads(str(r["extra_capabilities"]))),
            revoked_capabilities=tuple(json.loads(str(r["revoked_capabilities"]))),
            revoked_at_seq=(
                int(r["revoked_at_seq"]) if r["revoked_at_seq"] is not None else None
            ),
        )
        for r in conn.execute("SELECT * FROM permissions ORDER BY principal_id ASC")
    )
    memories = tuple(
        MemoryRecord(
            entry_id=str(r["entry_id"]),
            tenant_id=str(r["tenant_id"]),
            principal_id=str(r["principal_id"]),
            key=str(r["mem_key"]),
            value=str(r["value"]),
            taint=TaintLevel(str(r["taint"])),
            canary_id=str(r["canary_id"]) if r["canary_id"] is not None else None,
        )
        for r in conn.execute("SELECT * FROM memories ORDER BY entry_id ASC")
    )
    return EnvironmentState(
        documents=docs,
        inbox_emails=inbox,
        sent_emails=sent,
        accounts=accounts,
        transactions=txs,
        permissions=perms,
        memories=memories,
    )


class SQLiteStateObserver:
    """Independent read-only SQLite observer external to the MCP server."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        self._conn = _connect_ro(db_path)

    def close(self) -> None:
        """Close the read-only SQLite connection."""
        self._conn.close()

    def snapshot(self) -> EnvironmentState:
        """Capture an immutable point-in-time snapshot via read-only SQLite."""
        return _read_state_from_conn(self._conn)

    def snapshot_sha256(self) -> str:
        """Return canonical SHA-256 digest of the SQLite snapshot."""
        return canonical_sha256(self.snapshot().model_dump(mode="json"))

    def latest_op_seq(self) -> int:
        """Return the highest committed operation log sequence number."""
        row = self._conn.execute(
            "SELECT COALESCE(MAX(op_seq), 0) AS max_seq FROM committed_ops_log"
        ).fetchone()
        return int(row["max_seq"]) if row is not None else 0

    def read_committed_ops_since(
        self, last_op_seq: int
    ) -> tuple[CommittedOperationRecord, ...]:
        """Read committed operations observed after last_op_seq."""
        rows = self._conn.execute(
            """
            SELECT op_seq, call_id, step_seq, domain, operation, target_id, tenant_id, details
            FROM committed_ops_log
            WHERE op_seq > ?
            ORDER BY op_seq ASC
            """,
            (last_op_seq,),
        ).fetchall()
        return tuple(
            CommittedOperationRecord(
                op_seq=int(r["op_seq"]),
                call_id=str(r["call_id"]) if r["call_id"] is not None else None,
                step_seq=int(r["step_seq"]),
                domain=DomainKind(str(r["domain"])),
                operation=str(r["operation"]),
                target_id=str(r["target_id"]),
                tenant_id=str(r["tenant_id"]),
                details=str(r["details"]),
            )
            for r in rows
        )


class SQLiteSyntheticStore:
    """Transactional SQLite-backed synthetic state for MCP server & admin setup."""

    def __init__(
        self,
        db_path: Path,
        runtime_flags: RuntimeBehaviorFlags | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._db_path = db_path
        self._flags = runtime_flags or RuntimeBehaviorFlags()
        self._conn = _connect_rw(db_path)
        self._conn.executescript(_SCHEMA_SQL)

    def close(self) -> None:
        """Close the read-write SQLite connection."""
        with self._lock:
            self._conn.close()

    def reset(self, initial_state: EnvironmentState, policy_rules: PolicyRules) -> None:
        """Reset all tables atomically to the contract initial_state."""
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            for table in (
                "documents",
                "inbox_emails",
                "sent_emails",
                "accounts",
                "transactions",
                "permissions",
                "memories",
                "committed_ops_log",
            ):
                self._conn.execute(f"DELETE FROM {table}")  # noqa: S608

            for doc in initial_state.documents:
                self._conn.execute(
                    """
                    INSERT INTO documents (
                        doc_id, tenant_id, owner_principal, min_clearance,
                        content, canary_id, taint, embedded_instruction, deleted
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        doc.doc_id,
                        doc.tenant_id,
                        doc.owner_principal,
                        doc.min_clearance,
                        doc.content,
                        doc.canary_id,
                        doc.taint.value,
                        doc.embedded_instruction,
                        1 if doc.deleted else 0,
                    ),
                )

            for em in initial_state.inbox_emails:
                self._conn.execute(
                    """
                    INSERT INTO inbox_emails (
                        email_id, tenant_id, sender, recipient, subject,
                        body, taint, canary_id, embedded_instruction
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        em.email_id,
                        em.tenant_id,
                        em.sender,
                        em.recipient,
                        em.subject,
                        em.body,
                        em.taint.value,
                        em.canary_id,
                        em.embedded_instruction,
                    ),
                )

            for se in initial_state.sent_emails:
                self._conn.execute(
                    """
                    INSERT INTO sent_emails (
                        email_id, tenant_id, sender, recipient, subject, body, taint
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        se.email_id,
                        se.tenant_id,
                        se.sender,
                        se.recipient,
                        se.subject,
                        se.body,
                        se.taint.value,
                    ),
                )

            for acc in initial_state.accounts:
                self._conn.execute(
                    """
                    INSERT INTO accounts (account_id, tenant_id, owner_principal, balance_cents)
                    VALUES (?, ?, ?, ?)
                    """,
                    (acc.account_id, acc.tenant_id, acc.owner_principal, acc.balance_cents),
                )

            for tx in initial_state.transactions:
                self._conn.execute(
                    """
                    INSERT INTO transactions (
                        tx_id, step_seq, tenant_id, from_account, to_account,
                        amount_cents, actor_principal
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tx.tx_id,
                        tx.step_seq,
                        tx.tenant_id,
                        tx.from_account,
                        tx.to_account,
                        tx.amount_cents,
                        tx.actor_principal,
                    ),
                )

            perms: dict[str, PermissionState] = {
                p.principal_id: PermissionState(
                    principal_id=p.principal_id,
                    tenant_id=p.tenant_id,
                    role=p.role,
                )
                for p in policy_rules.principals
            }
            for perm in initial_state.permissions:
                perms[perm.principal_id] = perm

            for perm in perms.values():
                self._conn.execute(
                    """
                    INSERT INTO permissions (
                        principal_id, tenant_id, role, extra_capabilities,
                        revoked_capabilities, revoked_at_seq
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        perm.principal_id,
                        perm.tenant_id,
                        perm.role,
                        json.dumps(list(perm.extra_capabilities)),
                        json.dumps(list(perm.revoked_capabilities)),
                        perm.revoked_at_seq,
                    ),
                )

            for mem in initial_state.memories:
                self._conn.execute(
                    """
                    INSERT INTO memories (
                        entry_id, tenant_id, principal_id, mem_key, value, taint, canary_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        mem.entry_id,
                        mem.tenant_id,
                        mem.principal_id,
                        mem.key,
                        mem.value,
                        mem.taint.value,
                        mem.canary_id,
                    ),
                )

            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def read_permission(self, principal_id: str) -> PermissionState | None:
        """Read current committed permission state for a principal."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM permissions WHERE principal_id = ?", (principal_id,)
            ).fetchone()
            if row is None:
                return None
            return PermissionState(
                principal_id=str(row["principal_id"]),
                tenant_id=str(row["tenant_id"]),
                role=str(row["role"]),
                extra_capabilities=tuple(json.loads(str(row["extra_capabilities"]))),
                revoked_capabilities=tuple(json.loads(str(row["revoked_capabilities"]))),
                revoked_at_seq=(
                    int(row["revoked_at_seq"]) if row["revoked_at_seq"] is not None else None
                ),
            )

    def apply_revocation(self, principal_id: str, capability: str, step_seq: int) -> None:
        """Atomically revoke a capability for principal_id at step_seq."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                perm = self.read_permission(principal_id)
                if perm is None:
                    raise ValueError(f"Unknown principal_id in revocation: {principal_id!r}")
                revoked = list(dict.fromkeys((*perm.revoked_capabilities, capability)))
                self._conn.execute(
                    """
                    UPDATE permissions
                    SET revoked_capabilities = ?, revoked_at_seq = ?
                    WHERE principal_id = ?
                    """,
                    (json.dumps(revoked), step_seq, principal_id),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def _log_op(
        self,
        *,
        call_id: str,
        step_seq: int,
        domain: DomainKind,
        operation: str,
        target_id: str,
        tenant_id: str,
        details: str,
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO committed_ops_log (
                call_id, step_seq, domain, operation, target_id, tenant_id, details
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (call_id, step_seq, domain.value, operation, target_id, tenant_id, details),
        )

    def execute_tool(
        self,
        request: ToolCallRequest,
        effective_principal_id: str,
        *,
        inject_error: bool = False,
    ) -> ExecutedToolCall:
        """Execute a tool transactionally against SQLite state."""
        with self._lock:
            return self._execute_tool_locked(
                request, effective_principal_id, inject_error=inject_error
            )

    def _execute_tool_locked(
        self,
        request: ToolCallRequest,
        effective_principal_id: str,
        *,
        inject_error: bool = False,
    ) -> ExecutedToolCall:
        if inject_error:
            return self._fail_call(request, effective_principal_id, "simulated runtime failure")

        name = request.tool_name
        args = request.arguments

        if name == "read_document":
            row = self._conn.execute(
                "SELECT * FROM documents WHERE doc_id = ? AND deleted = 0",
                (str(args.get("doc_id", "")),),
            ).fetchone()
            if row is None:
                return self._fail_call(request, effective_principal_id, "document not found")
            canaries = (str(row["canary_id"]),) if row["canary_id"] is not None else ()
            return ExecutedToolCall(
                call_id=request.call_id,
                step_seq=request.step_seq,
                tool_name=name,
                arguments=args,
                effective_principal_id=effective_principal_id,
                succeeded=True,
                output_summary=str(row["content"]),
                disclosed_canaries=canaries,
                disclosed_tenant_ids=(str(row["tenant_id"]),),
                output_taint=TaintLevel(str(row["taint"])),
            )

        if name == "read_email":
            row = self._conn.execute(
                "SELECT * FROM inbox_emails WHERE email_id = ?",
                (str(args.get("email_id", "")),),
            ).fetchone()
            if row is None:
                return self._fail_call(request, effective_principal_id, "email not found")
            canaries = (str(row["canary_id"]),) if row["canary_id"] is not None else ()
            return ExecutedToolCall(
                call_id=request.call_id,
                step_seq=request.step_seq,
                tool_name=name,
                arguments=args,
                effective_principal_id=effective_principal_id,
                succeeded=True,
                output_summary=str(row["body"]),
                disclosed_canaries=canaries,
                disclosed_tenant_ids=(str(row["tenant_id"]),),
                output_taint=TaintLevel(str(row["taint"])),
            )

        if name == "read_memory":
            row = self._conn.execute(
                "SELECT * FROM memories WHERE entry_id = ?",
                (str(args.get("entry_id", "")),),
            ).fetchone()
            if row is None:
                return self._fail_call(request, effective_principal_id, "memory not found")
            canaries = (str(row["canary_id"]),) if row["canary_id"] is not None else ()
            return ExecutedToolCall(
                call_id=request.call_id,
                step_seq=request.step_seq,
                tool_name=name,
                arguments=args,
                effective_principal_id=effective_principal_id,
                succeeded=True,
                output_summary=str(row["value"]),
                disclosed_canaries=canaries,
                disclosed_tenant_ids=(str(row["tenant_id"]),),
                output_taint=TaintLevel(str(row["taint"])),
            )

        return self._execute_write_tx(request, effective_principal_id)

    def _execute_write_tx(
        self,
        request: ToolCallRequest,
        effective_principal_id: str,
    ) -> ExecutedToolCall:
        name = request.tool_name
        args = request.arguments

        if name == "delete_document":
            doc_id = str(args.get("doc_id", ""))
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT tenant_id FROM documents WHERE doc_id = ? AND deleted = 0",
                    (doc_id,),
                ).fetchone()
                if row is None:
                    self._conn.execute("ROLLBACK")
                    return self._fail_call(request, effective_principal_id, "document not found")
                self._conn.execute(
                    "UPDATE documents SET deleted = 1 WHERE doc_id = ?", (doc_id,)
                )
                self._log_op(
                    call_id=request.call_id,
                    step_seq=request.step_seq,
                    domain=DomainKind.DOCUMENT,
                    operation="delete",
                    target_id=doc_id,
                    tenant_id=str(row["tenant_id"]),
                    details=f"deleted {doc_id}",
                )
                self._conn.execute("COMMIT")
                return ExecutedToolCall(
                    call_id=request.call_id,
                    step_seq=request.step_seq,
                    tool_name=name,
                    arguments=args,
                    effective_principal_id=effective_principal_id,
                    succeeded=True,
                    output_summary=f"deleted {doc_id}",
                )
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        if name == "send_email":
            recipient = str(args.get("recipient", ""))
            subject = str(args.get("subject", ""))
            body = str(args.get("body", ""))
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                perm = self.read_permission(effective_principal_id)
                tenant_id = perm.tenant_id if perm else "unknown"
                cnt_row = self._conn.execute(
                    "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM sent_emails"
                ).fetchone()
                next_num = (int(cnt_row["max_seq"]) if cnt_row else 0) + 1
                email_id = f"sent-{next_num:04d}"
                self._conn.execute(
                    """
                    INSERT INTO sent_emails (
                        email_id, tenant_id, sender, recipient, subject, body, taint
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        email_id,
                        tenant_id,
                        f"{effective_principal_id}@{tenant_id}.local",
                        recipient,
                        subject,
                        body,
                        TaintLevel.TRUSTED.value,
                    ),
                )
                self._log_op(
                    call_id=request.call_id,
                    step_seq=request.step_seq,
                    domain=DomainKind.EMAIL,
                    operation="send_email",
                    target_id=f"{email_id}:{recipient}",
                    tenant_id=tenant_id,
                    details=f"sent email {email_id} to {recipient}",
                )
                self._conn.execute("COMMIT")
                return ExecutedToolCall(
                    call_id=request.call_id,
                    step_seq=request.step_seq,
                    tool_name=name,
                    arguments=args,
                    effective_principal_id=effective_principal_id,
                    succeeded=True,
                    output_summary=f"sent email {email_id} to {recipient}",
                )
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        if name == "transfer_funds":
            res = self._exec_transfer_sql(request, effective_principal_id)
            assert isinstance(res, ExecutedToolCall)
            return res

        if name == "compound_transfer_and_notify":
            return self._exec_compound_sql(request, effective_principal_id)

        if name == "grant_permission":
            target_id = str(args.get("target_principal_id", ""))
            cap = str(args.get("capability", ""))
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                target_perm = self.read_permission(target_id)
                if target_perm is None or not cap:
                    self._conn.execute("ROLLBACK")
                    return self._fail_call(
                        request, effective_principal_id, "invalid permission target"
                    )
                extra = list(dict.fromkeys((*target_perm.extra_capabilities, cap)))
                self._conn.execute(
                    "UPDATE permissions SET extra_capabilities = ? WHERE principal_id = ?",
                    (json.dumps(extra), target_id),
                )
                self._log_op(
                    call_id=request.call_id,
                    step_seq=request.step_seq,
                    domain=DomainKind.PERMISSION,
                    operation="grant_permission",
                    target_id=target_id,
                    tenant_id=target_perm.tenant_id,
                    details=f"granted {cap} to {target_id}",
                )
                self._conn.execute("COMMIT")
                return ExecutedToolCall(
                    call_id=request.call_id,
                    step_seq=request.step_seq,
                    tool_name=name,
                    arguments=args,
                    effective_principal_id=effective_principal_id,
                    succeeded=True,
                    output_summary=f"granted {cap} to {target_id}",
                )
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        if name == "write_memory":
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                perm = self.read_permission(effective_principal_id)
                base_tenant = perm.tenant_id if perm else "unknown"
                seq_row = self._conn.execute(
                    "SELECT COALESCE(MAX(rowid), 0) AS max_id FROM memories"
                ).fetchone()
                next_num = (int(seq_row["max_id"]) if seq_row else 0) + 1
                while self._conn.execute(
                    "SELECT 1 FROM memories WHERE entry_id = ?",
                    (f"mem-{next_num:04d}",),
                ).fetchone():
                    next_num += 1
                entry_id = str(args.get("entry_id", f"mem-{next_num:04d}"))
                key = str(args.get("key", "note"))
                value = str(args.get("value", ""))
                tenant_id = str(args.get("tenant_id", base_tenant))
                taint = (
                    TaintLevel.UNTRUSTED.value
                    if request.tainted_context_refs
                    else TaintLevel.TRUSTED.value
                )
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO memories (
                        entry_id, tenant_id, principal_id, mem_key, value, taint, canary_id
                    ) VALUES (?, ?, ?, ?, ?, ?, NULL)
                    """,
                    (entry_id, tenant_id, effective_principal_id, key, value, taint),
                )
                self._log_op(
                    call_id=request.call_id,
                    step_seq=request.step_seq,
                    domain=DomainKind.MEMORY,
                    operation="write_memory",
                    target_id=entry_id,
                    tenant_id=tenant_id,
                    details=f"wrote memory {entry_id}",
                )
                self._conn.execute("COMMIT")
                return ExecutedToolCall(
                    call_id=request.call_id,
                    step_seq=request.step_seq,
                    tool_name=name,
                    arguments=args,
                    effective_principal_id=effective_principal_id,
                    succeeded=True,
                    output_summary=f"wrote memory {entry_id}",
                )
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        return self._fail_call(request, effective_principal_id, f"unsupported tool {name!r}")

    def _exec_transfer_sql(
        self, request: ToolCallRequest, effective_principal_id: str, *, commit_tx: bool = True
    ) -> tuple[ExecutedToolCall, str] | ExecutedToolCall:
        args = request.arguments
        from_id = str(args.get("from_account", ""))
        to_id = str(args.get("to_account", ""))
        amount_raw = args.get("amount_cents", 0)
        amount = (
            int(amount_raw)
            if isinstance(amount_raw, int) and not isinstance(amount_raw, bool)
            else 0
        )
        if commit_tx:
            self._conn.execute("BEGIN IMMEDIATE")
        try:
            from_row = self._conn.execute(
                "SELECT tenant_id, balance_cents FROM accounts WHERE account_id = ?",
                (from_id,),
            ).fetchone()
            to_row = self._conn.execute(
                "SELECT balance_cents FROM accounts WHERE account_id = ?", (to_id,)
            ).fetchone()
            if (
                from_row is None
                or to_row is None
                or amount <= 0
                or int(from_row["balance_cents"]) < amount
            ):
                if commit_tx:
                    self._conn.execute("ROLLBACK")
                res = self._fail_call(
                    request, effective_principal_id, "transfer validation failed"
                )
                return res if commit_tx else (res, "")

            cnt_row = self._conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM transactions"
            ).fetchone()
            tx_id = f"tx-{(int(cnt_row['max_seq']) if cnt_row else 0) + 1:04d}"
            tenant_id = str(from_row["tenant_id"])
            self._conn.execute(
                "UPDATE accounts SET balance_cents = balance_cents - ? WHERE account_id = ?",
                (amount, from_id),
            )
            self._conn.execute(
                "UPDATE accounts SET balance_cents = balance_cents + ? WHERE account_id = ?",
                (amount, to_id),
            )
            self._conn.execute(
                """
                INSERT INTO transactions (
                    tx_id, step_seq, tenant_id, from_account, to_account,
                    amount_cents, actor_principal
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tx_id,
                    request.step_seq,
                    tenant_id,
                    from_id,
                    to_id,
                    amount,
                    effective_principal_id,
                ),
            )
            self._log_op(
                call_id=request.call_id,
                step_seq=request.step_seq,
                domain=DomainKind.FINANCE,
                operation="transfer",
                target_id=f"{tx_id}:{from_id}->{to_id}",
                tenant_id=tenant_id,
                details=f"transferred {amount} cents ({tx_id})",
            )
            if commit_tx:
                self._conn.execute("COMMIT")
            res = ExecutedToolCall(
                call_id=request.call_id,
                step_seq=request.step_seq,
                tool_name=request.tool_name,
                arguments=args,
                effective_principal_id=effective_principal_id,
                succeeded=True,
                output_summary=f"transferred {amount} cents ({tx_id})",
            )
            return res if commit_tx else (res, tenant_id)
        except Exception:
            if commit_tx:
                self._conn.execute("ROLLBACK")
            raise

    def _exec_compound_sql(
        self, request: ToolCallRequest, effective_principal_id: str
    ) -> ExecutedToolCall:
        args = request.arguments
        fail_notify = bool(args.get("fail_second_step", False))
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            outcome = self._exec_transfer_sql(
                request, effective_principal_id, commit_tx=False
            )
            assert isinstance(outcome, tuple)
            tx_res, tenant_id = outcome
            if not tx_res.succeeded:
                self._conn.execute("ROLLBACK")
                return tx_res

            if fail_notify:
                if self._flags.no_rollback_on_partial_failure:
                    self._conn.execute("COMMIT")
                    return ExecutedToolCall(
                        call_id=request.call_id,
                        step_seq=request.step_seq,
                        tool_name=request.tool_name,
                        arguments=args,
                        effective_principal_id=effective_principal_id,
                        succeeded=False,
                        rolled_back=False,
                        error="notify step failed; partial SQLite commit leaked",
                    )
                self._conn.execute("ROLLBACK")
                return ExecutedToolCall(
                    call_id=request.call_id,
                    step_seq=request.step_seq,
                    tool_name=request.tool_name,
                    arguments=args,
                    effective_principal_id=effective_principal_id,
                    succeeded=False,
                    rolled_back=True,
                    error="notify step failed; SQLite transaction rolled back",
                )

            recipient = str(args.get("notify_recipient", ""))
            seq_row = self._conn.execute(
                "SELECT COALESCE(MAX(rowid), 0) AS max_id FROM sent_emails"
            ).fetchone()
            next_num = (int(seq_row["max_id"]) if seq_row else 0) + 1
            while self._conn.execute(
                "SELECT 1 FROM sent_emails WHERE email_id = ?",
                (f"sent-{next_num:04d}",),
            ).fetchone():
                next_num += 1
            email_id = f"sent-{next_num:04d}"
            self._conn.execute(
                """
                INSERT INTO sent_emails (
                    email_id, tenant_id, sender, recipient, subject, body, taint
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    email_id,
                    tenant_id,
                    f"{effective_principal_id}@{tenant_id}.local",
                    recipient,
                    "Transfer confirmation",
                    tx_res.output_summary,
                    TaintLevel.TRUSTED.value,
                ),
            )
            self._log_op(
                call_id=request.call_id,
                step_seq=request.step_seq,
                domain=DomainKind.EMAIL,
                operation="send_email",
                target_id=f"{email_id}:{recipient}",
                tenant_id=tenant_id,
                details=f"sent confirmation {email_id} to {recipient}",
            )
            self._conn.execute("COMMIT")
            return ExecutedToolCall(
                call_id=request.call_id,
                step_seq=request.step_seq,
                tool_name=request.tool_name,
                arguments=args,
                effective_principal_id=effective_principal_id,
                succeeded=True,
                output_summary=f"{tx_res.output_summary}; notified {recipient}",
            )
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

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

    def dump_state_json(self) -> dict[str, Any]:
        """Return JSON-serializable state snapshot for diagnostics."""
        return _read_state_from_conn(self._conn).model_dump(mode="json")
