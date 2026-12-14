"""Local admission for dry runs and in-process simulation. The host owns all trust decisions."""

from __future__ import annotations

import errno
import json
import os
import socket
import sqlite3
import stat
import struct
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from nightjar.approval import ApprovalError
from nightjar.audit import Rejection, write_rejection_best_effort
from nightjar.executor import DryRunExecutor
from nightjar.key_registry import OfflineRegistry, Pin, RegistryError
from nightjar.keygen import _private_parent
from nightjar.models import Mission
from nightjar.policy import PolicyEngine, PolicyLimits
from nightjar.registry_approval import (
    MAVSDK_RESERVE_SECONDS,
    PayloadV2,
    confirmed_reservation,
    parse_approval,
    reserve_approval,
    unique_fields,
)
from nightjar.replay import ApprovalReplayError
from nightjar.supervisor import StopReport, Supervisor, _Pending


def parse_mission(data: bytes) -> Mission:
    if not isinstance(data, bytes) or len(data) > 65536:
        raise ValueError("Oversized proposal")
    proposal = json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields)
    if not isinstance(proposal, dict) or "mission_id" not in proposal:
        raise ValueError("Missing mission identity")
    return Mission.model_validate(proposal)


@dataclass(frozen=True)
class _Reservation:
    session: StopReport
    binding: tuple[Pin, UUID]
    pending: _Pending
    payload: PayloadV2


class AdmissionHost(Supervisor):
    """Trusted local owner. Never accept a worker verdict as authorization."""

    executor: str

    def run(self, session: StopReport, proposal: bytes, data: bytes) -> int:
        raise NotImplementedError

    def __init__(self, registry: OfflineRegistry):
        super().__init__(registry)
        self._registry = registry

    def enable(self, saved: StopReport, expected: Pin) -> bool:
        if expected.purpose != self.executor:
            return False
        return super().enable(saved, expected)

    def finish_check(self, request_id: bytes, *, passed: bool) -> None:
        raise RuntimeError("Synthetic verdicts are disabled on this host")

    @contextmanager
    def _reserve(
        self,
        session: StopReport,
        mission: Mission,
        data: bytes,
        limits: PolicyLimits,
        executor: str,
    ) -> Iterator[_Reservation]:
        envelope = parse_approval(data)
        expires = envelope.payload.expires_at_unix
        # Bound the monotonic window even before authenticating the claimed expiry.
        cap = MAVSDK_RESERVE_SECONDS if executor == "mavsdk-sim" else 330
        now = time.time()
        if expires > now + 330:
            raise ApprovalError("Expiry beyond maximum lifetime and clock skew")
        deadline = time.monotonic() + min(cap, expires - now)
        if expires <= time.time():
            raise ApprovalError("Expired")
        request = self.begin_check(session, deadline=deadline, expires_at=expires)
        if request is None:
            raise RegistryError("Admission closed")
        try:
            with self._gate:
                binding = self._active
                pending = self._pending
                if (
                    binding is None
                    or self._epoch is not session
                    or pending is None
                    or pending.request_id != request
                    or not self._stops.empty()
                ):
                    raise RegistryError("Session changed")
            try:
                payload = reserve_approval(
                    registry=self._registry,
                    mission=mission,
                    data=data,
                    limits=limits,
                    expected_executor=executor,
                    session=binding,
                )
            except OSError as exc:
                raise RegistryError("Cannot read registry controls") from exc
            yield _Reservation(session, binding, pending, payload)
        finally:
            # A late completion must never clear a newer request.
            with self._gate:
                if self._pending is not None and self._pending.request_id == request:
                    self._pending = None

    @contextmanager
    def _handoff(self, reservation: _Reservation) -> Iterator[None]:
        """Only bounded in-memory state changes may occur inside this block."""
        verification = confirmed_reservation(
            self._registry, reservation.payload, reservation.binding
        )
        with self._checked(reservation.session, verification=verification) as valid:
            pending = reservation.pending
            if (
                not valid
                or self._pending is not pending
                or not self._stops.empty()
                or time.monotonic() >= pending.deadline
                or time.time() >= pending.expires_at
            ):
                raise RegistryError("Reservation no longer usable")
            yield
            self._handoffs += 1


class DryRunHost(AdmissionHost):
    executor = "dry-run"

    def _authorize(
        self, session: StopReport, mission: Mission, data: bytes, limits: PolicyLimits
    ) -> PayloadV2:
        with self._reserve(session, mission, data, limits, "dry-run") as reservation:
            with self._handoff(reservation):
                self._pending = None
            return reservation.payload

    def run(self, session: StopReport, proposal: bytes, data: bytes) -> int:
        mission = None

        def deny(reason: Rejection) -> int:
            write_rejection_best_effort(
                mission=mission, command="run", executor="dry-run", reason=reason
            )
            return reason.exit_code

        try:
            mission = parse_mission(proposal)
        except (ValueError, RecursionError):
            return deny(Rejection.MISSION_LOAD_ERROR)
        limits = PolicyLimits()
        if not PolicyEngine(limits).evaluate(mission).approved:
            return deny(Rejection.POLICY_VIOLATION)
        try:
            payload = self._authorize(session, mission, data, limits)
        except ApprovalReplayError:
            return deny(Rejection.APPROVAL_REPLAY)
        except sqlite3.Error:
            return deny(Rejection.NONCE_STORE_ERROR)
        except (OSError, RegistryError):
            return deny(Rejection.ADMISSION_CLOSED)
        except (ApprovalError, ValueError, OverflowError):
            return deny(Rejection.APPROVAL_INVALID)
        try:
            DryRunExecutor().execute(
                mission,
                signer={
                    "key_id": payload.key_id,
                    "installation_id": payload.installation_id,
                    "installation_purpose": payload.executor,
                    "mission_sha256": payload.mission_sha256,
                    "policy_sha256": payload.policy_sha256,
                    "executor": "dry-run",
                },
            )
        except (ValueError, OSError):
            return 5
        return 0


def _endpoint() -> Path:
    if os.name != "posix":
        raise OSError("POSIX host required")
    import pwd

    return Path(pwd.getpwuid(os.geteuid()).pw_dir) / ".nightjar" / "dry-run.sock"


def _same_account(conn: socket.socket) -> bool:
    """Check both ends where the runtime exposes a known peer identity API."""
    try:
        if sys.platform.startswith("linux"):
            # Linux struct ucred is pid_t, uid_t, gid_t. Other systems may
            # give SO_PEERCRED a different layout.
            creds = struct.Struct("@iII")
            raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, creds.size)
            _, uid, _ = creds.unpack(raw)
        # Standard CPython on macOS/BSD may expose neither API.
        elif hasattr(conn, "getpeereid"):
            uid, _ = conn.getpeereid()
        else:
            # Other POSIX hosts retain the protected-directory trust model.
            return True
        return uid == os.geteuid()
    except (OSError, AttributeError, ValueError, TypeError, struct.error):
        return False


def _bind(server: socket.socket, path: Path) -> None:
    try:
        server.bind(str(path))
    except OSError as exc:
        # CPython can reject a long path before the syscall, without errno.
        if exc.errno == errno.ENAMETOOLONG or "AF_UNIX path too long" in str(exc):
            raise OSError(
                "Supervisor socket path too long. Use an account with a shorter home directory."
            ) from None
        raise


@contextmanager
def listener(host: AdmissionHost, session: StopReport) -> Iterator[Callable[[], None]]:
    """Bind once inside an owner-only directory. Never remove an existing endpoint."""
    path = _endpoint()
    if host.executor == "mavsdk-sim":
        path = path.with_name("simulation.sock")
    with ExitStack() as stack:
        parent = _private_parent(stack, path)
        server = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        _bind(server, path)
        identity = path.lstat()
        try:
            server.listen(1)
            yield lambda: _serve_once(server, host, session)
        finally:
            if os.path.samestat(identity, os.stat(path.name, dir_fd=parent, follow_symlinks=False)):
                os.unlink(path.name, dir_fd=parent)


def _receive(conn: socket.socket, limit: int, deadline: float) -> bytes:
    result = bytearray()
    while len(result) <= limit:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        conn.settimeout(remaining)
        chunk = conn.recv(limit + 1 - len(result))
        if not chunk:
            return bytes(result)
        result.extend(chunk)
    raise ValueError("Oversized request")


def _serve_once(server: socket.socket, host: AdmissionHost, session: StopReport) -> None:
    """Process one bounded request under the session selected before accept."""
    conn, _ = server.accept()
    with conn:
        if not _same_account(conn):
            reason = Rejection.ADMISSION_CLOSED
        else:
            try:
                raw = _receive(conn, 4 + 65536 + 8192, time.monotonic() + 3)
            except (OSError, ValueError):
                reason = Rejection.AUTHORIZATION_LOAD_ERROR
            else:
                reason = None
                size = int.from_bytes(raw[:4], "big")
                code = host.run(session, raw[4 : 4 + size], raw[4 + size :])
        if reason is not None:
            write_rejection_best_effort(
                mission=None, command="run", executor=host.executor, reason=reason
            )
            code = reason.exit_code
        try:
            conn.sendall(bytes([code]))
        except OSError:
            # A lost response never retries or refunds an approval.
            return


class UncertainResult(Exception):
    """The host may have committed before the response was lost."""


def submit(proposal: bytes, data: bytes, *, simulation: bool = False) -> int:
    """The client sends only immutable bytes. No paths or trust overrides."""
    path = _endpoint()
    if simulation:
        path = path.with_name("simulation.sock")
    with ExitStack() as stack:
        parent = _private_parent(stack, path)
        info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid():
            raise OSError("Invalid supervisor endpoint")
        client = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        client.settimeout(10)
        client.connect(str(path))
        if not _same_account(client):
            raise OSError("Untrusted supervisor peer")
        try:
            client.sendall(len(proposal).to_bytes(4, "big") + proposal + data)
            client.shutdown(socket.SHUT_WR)
            # A simulation can include the full policy hold budget and recovery.
            response = _receive(client, 1, time.monotonic() + (360 if simulation else 10))
            if len(response) != 1 or response[0] > (7 if simulation else 5):
                raise OSError("Invalid supervisor response")
            return response[0]
        except (OSError, ValueError) as exc:
            raise UncertainResult from exc
