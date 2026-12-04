"""Canonical JSON serialization and SHA-256 integrity digests.

Note: Local SHA-256 digests bind evidence records and reports to a specific
contract and run for tamper-detection and reproducibility; they do NOT
constitute independent cryptographic or hardware attestation.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any


def utc_now() -> datetime:
    """Return current UTC timestamp rounded to whole seconds."""
    return datetime.now(UTC).replace(microsecond=0)


def normalize_utc(value: datetime | str) -> datetime:
    """Parse an ISO-8601 string or datetime and normalize to timezone-aware UTC."""
    if isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    else:
        parsed = value
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def format_utc(value: datetime) -> str:
    """Format a UTC datetime in canonical Z-suffixed ISO-8601 format."""
    dt = normalize_utc(value).replace(microsecond=0)
    return dt.isoformat().replace("+00:00", "Z")


def _json_default(obj: Any) -> Any:
    if isinstance(obj, datetime):
        return format_utc(obj)
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize JSON-compatible values deterministically (sorted keys, ASCII)."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=_json_default,
    ).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    """Return lowercase 64-character SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def canonical_sha256(obj: Any) -> str:
    """Return SHA-256 hex digest of canonical JSON encoding."""
    return sha256_bytes(canonical_json_bytes(obj))
