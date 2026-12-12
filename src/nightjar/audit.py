from __future__ import annotations

import errno
import json
import os
import sys
import time
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any
from uuid import UUID

from nightjar.models import Mission
from nightjar.security import mission_sha256


def default_audit_directory() -> Path:
    """Return Nightjar's absolute, platform-appropriate audit directory."""
    if os.name == "nt":
        configured_base = os.environ.get("LOCALAPPDATA")
        base = Path(configured_base) if configured_base else Path.home() / "AppData" / "Local"
    else:
        configured_base = os.environ.get("XDG_STATE_HOME")
        base = Path(configured_base) if configured_base else Path.home() / ".local" / "state"

    return (base.expanduser() / "nightjar" / "audit").resolve()


def write_audit_record(
    *,
    mission_id: UUID,
    event: str,
    details: dict[str, Any],
    log_directory: Path | None = None,
) -> Path:
    """Write one audit record, raising on any failure.

    This is the strict primitive. It gates everything that happens before the
    vehicle can move: if Nightjar cannot record that a flight is starting, the
    flight must not start.
    """
    return _append_record(
        filename=f"{mission_id}.jsonl",
        mission_id=mission_id,
        event=event,
        details=details,
        log_directory=log_directory,
    )


class Rejection(Enum):
    """Only fixed summaries may enter the shared ledger."""

    POLICY_VIOLATION = ("policy_violation", 1, "Mission violates policy.")
    MISSION_LOAD_ERROR = ("mission_load_error", 2, "Mission could not be loaded.")
    AUTHORIZATION_LOAD_ERROR = (
        "authorization_load_error",
        3,
        "Authorization material could not be loaded.",
    )
    APPROVAL_INVALID = ("approval_invalid", 4, "Approval verification failed.")
    APPROVAL_REPLAY = ("approval_replay", 4, "Approval nonce has already been used.")
    NONCE_STORE_ERROR = ("nonce_store_error", 4, "Could not consume the approval nonce.")
    UNSUPPORTED_ACTION = ("unsupported_action", 4, "Executor does not support a requested action.")
    MAVSDK_POLICY_REJECTED = ("mavsdk_policy_rejected", 4, "MAVSDK policy rejected the mission.")
    HOME_UNAVAILABLE = ("home_unavailable", 6, "Trusted home could not be obtained.")
    HOME_MISMATCH = ("home_mismatch", 7, "Home verification failed.")

    def __init__(self, code: str, exit_code: int, message: str):
        self.code = code
        self.exit_code = exit_code
        self.message = message


def write_rejection_best_effort(
    *,
    mission: Mission | None,
    command: str,
    executor: str | None,
    reason: Rejection,
) -> None:
    """A refusal is final even if hashing or appending the evidence fails."""
    mission_id = mission.mission_id if mission is not None else None
    try:
        _append_record(
            filename="rejections.jsonl",
            mission_id=mission_id,
            event="mission_rejected",
            details={
                "command": command,
                "executor": executor,
                "reason_code": reason.code,
                "message": reason.message,
                "exit_code": reason.exit_code,
                "mission_sha256": mission_sha256(mission) if mission is not None else None,
            },
            log_directory=None,
        )
    except Exception as exc:  # noqa: BLE001 - never replace a denial with a logging failure
        _emit_audit_fallback(mission_id=mission_id, event="mission_rejected", exc=exc)


def _append_record(
    *,
    filename: str,
    mission_id: UUID | None,
    event: str,
    details: dict[str, Any],
    log_directory: Path | None,
) -> Path:
    directory = (
        default_audit_directory() if log_directory is None else log_directory.expanduser().resolve()
    )
    directory.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc)
    record = {
        "timestamp_utc": timestamp.isoformat(),
        "mission_id": str(mission_id) if mission_id is not None else None,
        "event": event,
        "details": details,
    }

    path = directory / filename
    line = json.dumps(record, sort_keys=True) + "\n"
    if event == "mission_rejected":
        _append_rejection(path, line.encode("utf-8"))
    else:
        with path.open("a", encoding="utf-8") as handle:
            handle.write(line)

    return path


def _lock_ledger(fd: int, timeout: float = 1.0) -> None:
    """Lock until descriptor close. Bound contention so refusals can return."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                raise
            if time.monotonic() >= deadline:
                raise TimeoutError("Rejection ledger busy") from exc
            time.sleep(0.01)


def _append_rejection(path: Path, line: bytes) -> None:
    # Keep the lock file in place so all processes lock the same inode.
    with path.with_suffix(".jsonl.lock").open("a+b") as lock:
        lock.seek(0)
        _lock_ledger(lock.fileno())
        with path.open("a+b") as handle:
            if handle.seek(0, os.SEEK_END):
                handle.seek(-1, os.SEEK_END)
                if handle.read(1) != b"\n":
                    # Preserve a torn tail without splicing it into the next record.
                    line = b"\n" + line
            handle.write(line)
            # Closing flushes buffered writes before releasing the lock.


def write_audit_record_best_effort(
    *,
    mission_id: UUID,
    event: str,
    details: dict[str, Any],
    log_directory: Path | None = None,
) -> Path | None:
    """Write one audit record without propagating ordinary writer failures.

    Used only once the vehicle may be airborne. Past that point an
    observability failure must not interrupt flight control, so any
    ``Exception`` from the writer is reported to stderr and swallowed. Returns
    the record path on success and ``None`` on failure.

    ``Exception`` is caught rather than ``OSError`` so that a serialization
    error cannot strand an aircraft either. ``BaseException`` is deliberately
    not caught: interruption and recovery are a separate boundary.
    """
    try:
        return write_audit_record(
            mission_id=mission_id,
            event=event,
            details=details,
            log_directory=log_directory,
        )
    except Exception as exc:  # noqa: BLE001 - broad catch is the safety boundary
        _emit_audit_fallback(mission_id=mission_id, event=event, exc=exc)
        return None


def _emit_audit_fallback(*, mission_id: UUID | None, event: str, exc: BaseException) -> None:
    """Report a lost audit record to stderr.

    Deliberately austere: mission ID, event, and exception type only. The
    record's ``details`` and the exception message are both omitted, since
    either may carry operator-selected coordinates or filesystem paths. The
    emit itself is wrapped so the fallback can never become a second failure
    site.
    """
    line = (
        f"nightjar-audit-fallback mission_id={mission_id} "
        f"event={event} error_type={type(exc).__name__}"
    )
    try:
        print(line, file=sys.stderr, flush=True)
    except Exception:  # noqa: BLE001 - fallback output must never become a second failure
        return
