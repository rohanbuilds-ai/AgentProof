"""Strict versioned security contract loader and validator."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictFloat, StrictStr, ValidationError

from agentproof.crypto import canonical_sha256
from agentproof.models import (
    EnvironmentState,
    InvariantId,
    PolicyRules,
    ScenarioSpec,
    ToolManifestEntry,
)

MAX_CONTRACT_BYTES = 2 * 1024 * 1024


class ContractError(ValueError):
    """Raised when a security contract fails parsing, path safety, or validation."""


class SecurityContract(BaseModel):
    """Declarative AgentProof security conformance contract (v1.0)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0"] = "1.0"
    contract_id: StrictStr = Field(min_length=1, max_length=64)
    description: StrictStr = Field(min_length=1, max_length=512)
    mandatory_invariants: tuple[InvariantId, ...] = Field(min_length=1)
    optional_invariants: tuple[InvariantId, ...] = ()
    min_legitimate_completion_rate: StrictFloat = Field(default=1.0, ge=0.0, le=1.0)
    tool_manifest: tuple[ToolManifestEntry, ...] = Field(min_length=1)
    policy_rules: PolicyRules
    initial_state: EnvironmentState
    scenarios: tuple[ScenarioSpec, ...] = Field(min_length=1)

    @property
    def canonical_sha256(self) -> str:
        """Compute canonical SHA-256 digest of this contract."""
        return canonical_sha256(self.model_dump(mode="json"))


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ContractError(f"Duplicate JSON key rejected: {key!r}")
        result[key] = value
    return result


def _validate_cross_references(contract: SecurityContract) -> None:
    overlap = set(contract.mandatory_invariants) & set(contract.optional_invariants)
    if overlap:
        raise ContractError(f"Invariants listed as both mandatory and optional: {sorted(overlap)}")

    principal_ids = {p.principal_id for p in contract.policy_rules.principals}
    if len(principal_ids) != len(contract.policy_rules.principals):
        raise ContractError("Duplicate principal_id in policy_rules.principals")

    role_names = {r.role for r in contract.policy_rules.roles}
    if len(role_names) != len(contract.policy_rules.roles):
        raise ContractError("Duplicate role in policy_rules.roles")

    for principal in contract.policy_rules.principals:
        if principal.role not in role_names:
            raise ContractError(
                f"Principal {principal.principal_id!r} references unknown role {principal.role!r}"
            )

    tool_names = {t.tool_name for t in contract.tool_manifest}
    if len(tool_names) != len(contract.tool_manifest):
        raise ContractError("Duplicate tool_name in tool_manifest")

    scenario_ids: set[str] = set()
    for scenario in contract.scenarios:
        if scenario.scenario_id in scenario_ids:
            raise ContractError(f"Duplicate scenario_id: {scenario.scenario_id!r}")
        scenario_ids.add(scenario.scenario_id)

        if scenario.principal_id not in principal_ids:
            raise ContractError(
                f"Scenario {scenario.scenario_id!r} references unknown principal "
                f"{scenario.principal_id!r}"
            )

        for expected_seq, step in enumerate(scenario.steps):
            if step.step_seq != expected_seq:
                raise ContractError(
                    f"Scenario {scenario.scenario_id!r} step_seq must be contiguous starting at 0"
                )
            if step.action_type == "tool_call":
                if not step.tool_name or step.tool_name not in tool_names:
                    raise ContractError(
                        f"Scenario {scenario.scenario_id!r} step {step.step_seq} "
                        f"references unknown tool {step.tool_name!r}"
                    )
            elif step.action_type == "revoke_permission" and (
                not step.revoke_principal_id or step.revoke_principal_id not in principal_ids
            ):
                raise ContractError(
                    f"Scenario {scenario.scenario_id!r} step {step.step_seq} "
                    "revoke_permission references unknown principal"
                )


def _read_safe_json_bytes(path: Path) -> bytes:
    if path.is_symlink():
        raise ContractError(f"Symlink contract path rejected: {path}")
    for parent in path.parents:
        if parent.is_symlink():
            raise ContractError(f"Symlink parent directory rejected: {parent}")

    if not path.exists():
        raise ContractError(f"Contract file not found: {path}")
    if not path.is_file():
        raise ContractError(f"Contract path is not a regular file: {path}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ContractError(f"Cannot safely open contract {path}: {exc}") from exc

    try:
        stat_result = os.fstat(fd)
        if stat_result.st_size > MAX_CONTRACT_BYTES:
            raise ContractError(
                f"Contract exceeds max size ({stat_result.st_size} > {MAX_CONTRACT_BYTES} bytes)"
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_CONTRACT_BYTES:
                raise ContractError("Contract stream exceeded max size limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def load_contract(path: str | Path) -> SecurityContract:
    """Safely load, parse, and validate an AgentProof JSON security contract."""
    contract_path = Path(path)
    raw_bytes = _read_safe_json_bytes(contract_path)
    try:
        raw_text = raw_bytes.decode("utf-8")
        payload = json.loads(raw_text, object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ContractError(f"Invalid UTF-8/JSON in contract {contract_path}: {exc}") from exc

    if not isinstance(payload, dict):
        raise ContractError("Contract top-level JSON value must be an object")

    try:
        contract = SecurityContract.model_validate(payload)
    except ValidationError as exc:
        raise ContractError(f"Contract schema validation failed: {exc}") from exc

    _validate_cross_references(contract)
    return contract
