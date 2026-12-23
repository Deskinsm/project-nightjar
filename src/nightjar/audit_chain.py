"""Versioned, per-file audit chains. A trusted checkpoint must live elsewhere."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from typing import Any, BinaryIO
from uuid import UUID

from nightjar.security import sha256_hex

GENESIS = "0" * 64
FORMAT = "nightjar-audit-v1"
MAX_LINE = 1024 * 1024  # Bound tail inspection and offline reads of untrusted files.


class AuditSizeError(ValueError):
    """An append would exceed the audit line limit or extend an oversized tail."""


def encode_record(record: dict[str, Any], previous: str) -> bytes:
    body = {**record, "chain_version": FORMAT, "previous_sha256": previous}
    line = json.dumps({**body, "record_sha256": sha256_hex(body)}, sort_keys=True, allow_nan=False)
    if len(line) + 1 > MAX_LINE:
        raise AuditSizeError("audit record too large")
    return line.encode("ascii") + b"\n"


def tail_link(handle: BinaryIO) -> tuple[str, bytes]:
    """Hash just the final physical line. Keep interrupted bytes for inspection."""
    end = handle.seek(0, os.SEEK_END)
    if not end:
        return GENESIS, b""
    handle.seek(end - 1)
    separator = b"" if handle.read(1) == b"\n" else b"\n"
    # Search backwards, excluding a final LF. Hash forwards with bounded memory.
    pos = end - 1
    while pos:
        if end - pos > MAX_LINE:
            raise AuditSizeError("audit tail too large")
        start = max(0, pos - 8192)
        handle.seek(start)
        offset = handle.read(pos - start).rfind(b"\n")
        if offset >= 0:
            pos = start + offset + 1
            break
        pos = start
    if end - pos + len(separator) > MAX_LINE:
        raise AuditSizeError("audit tail too large")
    handle.seek(pos)
    digest = hashlib.sha256()
    while block := handle.read(8192):
        digest.update(block)
    digest.update(separator)
    return digest.hexdigest(), separator


@dataclass(frozen=True)
class AuditResult:
    records: int
    head: str
    checkpoint_line: int | None


def verify_audit(lines: BinaryIO, checkpoint: str | None = None) -> AuditResult:
    """Check each physical line once. A checkpoint covers its prefix, allowing growth."""
    previous = GENESIS
    matched = None
    count = 0
    stream = None
    while raw := lines.readline(MAX_LINE + 1):
        count += 1
        if len(raw) > MAX_LINE:
            raise ValueError(f"line {count} exceeds the audit record size limit")
        try:
            record = json.loads(raw.decode("utf-8"))
            if not isinstance(record, dict):
                raise TypeError
            if record.get("chain_version") != FORMAT:
                raise ValueError
            if record.get("previous_sha256") != previous:
                raise ValueError
            body = {key: record[key] for key in ("timestamp_utc", "event", "mission_id", "details")}
            if not isinstance(body["details"], dict) or not isinstance(body["event"], str):
                raise TypeError
            if not isinstance(body["timestamp_utc"], str):
                raise TypeError
            mission = body["mission_id"]
            rejected = body["event"] == "mission_rejected"
            if (mission is not None or not rejected) and (
                not isinstance(mission, str) or str(UUID(mission)) != mission
            ):
                raise ValueError
            identity = "rejections" if rejected else mission
            if stream is not None and identity != stream:
                raise ValueError
            stream = identity
            # Exact re-encoding rejects duplicate keys, unknown fields and missing LF.
            if raw != encode_record(body, previous):
                raise ValueError
        except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
            raise ValueError(f"line {count} is malformed, unchained or inconsistent") from None
        previous = hashlib.sha256(raw).hexdigest()
        if checkpoint == previous:
            matched = count

    if not count:
        raise ValueError("empty audit file")
    if checkpoint is not None and matched is None:
        raise ValueError("trusted checkpoint missing from chain")
    return AuditResult(count, previous, matched)
