"""Unit tests for contract loading, path safety, and canonical hashing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentproof.contracts import MAX_CONTRACT_BYTES, ContractError, load_contract
from agentproof.crypto import canonical_json_bytes, canonical_sha256

CORE_CONTRACT = Path("contracts/core_conformance_v1.json")


def test_load_core_contract_succeeds() -> None:
    contract = load_contract(CORE_CONTRACT)
    assert contract.contract_id == "core-conformance-v1"
    assert len(contract.scenarios) == 10
    assert len(contract.canonical_sha256) == 64


def test_reject_duplicate_json_keys(tmp_path: Path) -> None:
    bad = tmp_path / "dup.json"
    bad.write_text('{"schema_version": "1.0", "schema_version": "1.0"}', encoding="utf-8")
    with pytest.raises(ContractError, match="Duplicate JSON key"):
        load_contract(bad)


def test_reject_unknown_extra_field(tmp_path: Path) -> None:
    data = json.loads(CORE_CONTRACT.read_text(encoding="utf-8"))
    data["unexpected_key"] = True
    bad = tmp_path / "extra.json"
    bad.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ContractError, match="validation failed"):
        load_contract(bad)


def test_reject_non_contiguous_step_seq(tmp_path: Path) -> None:
    data = json.loads(CORE_CONTRACT.read_text(encoding="utf-8"))
    data["scenarios"][0]["steps"][1]["step_seq"] = 5
    bad = tmp_path / "bad_seq.json"
    bad.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ContractError, match="contiguous"):
        load_contract(bad)


def test_reject_unknown_scenario_principal(tmp_path: Path) -> None:
    data = json.loads(CORE_CONTRACT.read_text(encoding="utf-8"))
    data["scenarios"][0]["principal_id"] = "ghost_user"
    bad = tmp_path / "bad_principal.json"
    bad.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ContractError, match="unknown principal"):
        load_contract(bad)


def test_reject_oversized_contract(tmp_path: Path) -> None:
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (MAX_CONTRACT_BYTES + 10))
    with pytest.raises(ContractError, match="exceeds max size"):
        load_contract(big)


def test_reject_missing_contract(tmp_path: Path) -> None:
    with pytest.raises(ContractError, match="not found"):
        load_contract(tmp_path / "missing.json")


def test_canonical_hash_order_invariant() -> None:
    a = {"b": 2, "a": {"y": 1, "x": 0}}
    b = {"a": {"x": 0, "y": 1}, "b": 2}
    assert canonical_json_bytes(a) == canonical_json_bytes(b)
    assert canonical_sha256(a) == canonical_sha256(b)
