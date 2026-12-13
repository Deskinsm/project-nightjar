"""Phase 4A admission model for software simulation. No executor or command channel.

Only the trusted host owns this object. Workers receive a correlation ID only.
The final operation is a synthetic observation inside the supervisor, never
a permit to call an adapter later.
"""

from __future__ import annotations

import math
import secrets
import threading
import time
from collections.abc import Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager
from dataclasses import dataclass
from queue import SimpleQueue
from typing import Protocol
from uuid import UUID

from nightjar.key_registry import Pin

_STOP_SECONDS = 2.0


class Controls(Protocol):
    """OfflineRegistry on POSIX, isolated control doubles in portable tests."""

    def stop(self) -> None: ...
    def enabled_session(self) -> AbstractContextManager[tuple[Pin, UUID]]: ...


@dataclass(frozen=True, eq=False)
class StopReport:
    """A point-in-time acknowledgement. Never evidence of a database revocation."""

    closed: bool
    durable: bool = False

    @property
    def status(self) -> str:
        if not self.closed:
            return "stop unconfirmed"
        if not self.durable:
            return "admission closed, durable stop unconfirmed"
        return "admission closed, durable stop recorded"


@dataclass(frozen=True)
class _Pending:
    request_id: bytes
    deadline: float
    expires_at: float


class Supervisor:
    """Local trusted caller API. Always starts closed and requires explicit reconciliation."""

    def __init__(self, controls: Controls):
        self._controls = controls
        self._gate = threading.Lock()
        self._management = threading.Lock()
        self._stops: SimpleQueue[None] = SimpleQueue()
        self._epoch: StopReport | None = None
        self._active: tuple[Pin, UUID] | None = None
        self._pending: _Pending | None = None
        self._handoffs = 0

    def stop(self) -> StopReport:
        """Latch closed before any persistence. A timeout quarantines this instance."""
        deadline = time.monotonic() + _STOP_SECONDS
        # One marker per stop gives queued stops priority over new work. An
        # unconfirmed stop leaves its marker behind permanently. No worker,
        # registry, publisher, recovery task or adapter holds this lock.
        self._stops.put(None)
        if not self._gate.acquire(timeout=max(0.0, deadline - time.monotonic())):
            return StopReport(False)
        try:
            self._active = None
            self._pending = None
            self._epoch = None
            if time.monotonic() >= deadline:
                return StopReport(False)
            self._stops.get_nowait()
            self._epoch = StopReport(True)
            return self._epoch
        finally:
            self._gate.release()

    def publish_stop(self, report: StopReport) -> StopReport:
        """Separate administrative step. Failure or stale acknowledgement cannot reopen."""
        if not report.closed or report.durable:
            raise ValueError("Expected a fresh closure acknowledgement")
        if not self._management.acquire(blocking=False):
            return report
        try:
            with self._gate:
                if self._epoch is None or report is not self._epoch or self._active is not None:
                    raise ValueError("Stale closure acknowledgement")
            try:
                self._controls.stop()
            except Exception:  # noqa: BLE001 - an uncertain publication is never success
                return report
            saved = StopReport(True, True)
            with self._gate:
                if report is self._epoch:
                    self._epoch = saved
            return saved
        finally:
            self._management.release()

    def enable(self, saved: StopReport, expected: Pin) -> bool:
        """Reconcile one explicit admin request against freshly enabled controls.

        The administrator must have separately reconciled and enabled the
        registry. Never write enabled state here, especially after a late check.
        """
        if not self._management.acquire(blocking=False):
            return False
        try:
            with self._gate:
                if (
                    self._epoch is None
                    or saved is not self._epoch
                    or not saved.durable
                    or not self._stops.empty()
                    or self._active is not None
                ):
                    return False
            with self._controls.enabled_session() as observed:
                pin, _ = observed
                if not pin.key_id or pin != expected:
                    return False
                with self._gate:
                    if saved is not self._epoch or not self._stops.empty():
                        return False
                    self._active = observed
                    return True
        finally:
            self._management.release()

    @contextmanager
    def _checked(
        self,
        session: StopReport,
        *,
        verification: AbstractContextManager[tuple[Pin, UUID]] | None = None,
    ) -> Iterator[bool]:
        """Refresh outside the gate. Hold registry writer exclusion through the decision."""
        with self._gate:
            expected = self._active
        with ExitStack() as stack:
            try:
                if verification is None:
                    verification = self._controls.enabled_session()
                matches = stack.enter_context(verification) == expected
            except Exception:  # noqa: BLE001 - unavailable controls invalidate this session
                matches = False
            with self._gate:
                if self._epoch is not session or self._active is None or not self._stops.empty():
                    yield False
                elif not matches:
                    self._active = None
                    self._pending = None
                    self._epoch = None
                    yield False
                else:
                    yield True

    def begin_check(
        self, session: StopReport, *, deadline: float, expires_at: float
    ) -> bytes | None:
        """Start one isolated check with trusted absolute monotonic and UTC cutoffs."""
        deadline, expires_at = float(deadline), float(expires_at)
        if not math.isfinite(deadline) or not math.isfinite(expires_at):
            return None
        request = _Pending(secrets.token_bytes(32), deadline, expires_at)
        with self._gate:
            if (
                self._active is None
                or session is not self._epoch
                or self._pending is not None
                or not self._stops.empty()
                or time.monotonic() >= deadline
                or time.time() >= expires_at
            ):
                return None
        with self._checked(session) as valid:
            if (
                not valid
                or self._pending is not None
                or time.monotonic() >= deadline
                or time.time() >= expires_at
            ):
                return None
            self._pending = request
            return request.request_id

    def finish_check(self, request_id: bytes, *, passed: bool) -> None:
        """Consume a matching result once. Only a synthetic handoff is observable."""
        if type(request_id) is not bytes or len(request_id) != 32:
            return
        with self._gate:
            pending = self._pending
            if pending is None or pending.request_id != request_id:
                return
            session = self._epoch
            if passed is not True or session is None:
                self._pending = None
                return
        with self._checked(session) as valid:
            if not valid or self._pending is not pending:
                return
            self._pending = None
            if (
                self._active is not None
                and time.monotonic() < pending.deadline
                and time.time() < pending.expires_at
                and self._stops.empty()
            ):
                # This counter is the entire simulated effect. No callback,
                # downstream queue, worker permit or acknowledgement wait.
                self._handoffs += 1

    @property
    def handoffs(self) -> int:
        """Cumulative synthetic handoffs, for inspection only."""
        with self._gate:
            return self._handoffs
