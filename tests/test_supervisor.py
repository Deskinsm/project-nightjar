import multiprocessing
import os
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from threading import Event
from types import SimpleNamespace
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nightjar import supervisor
from nightjar.key_registry import OfflineRegistry, Pin, RegistryError, fingerprint
from nightjar.locking import lock_exclusive
from nightjar.supervisor import StopReport, Supervisor


class Controls:
    def __init__(self):
        self.pin = Pin(
            purpose="dry-run",
            installation_id=uuid4(),
            generation=1,
            key_id="1" * 64,
            history_sha256="2" * 64,
        )
        self.enabled = True
        self.enable_id = uuid4()

    def stop(self):
        self.enabled = False

    @contextmanager
    def enabled_session(self):
        yield self.inspect(require_enabled=True), self.enable_id

    def inspect(self, *, require_enabled):
        assert require_enabled
        if not self.enabled:
            raise RegistryError("stopped")
        return self.pin


def start(host, controls):
    receipt = host.publish_stop(host.stop())
    assert receipt.closed and receipt.durable
    controls.enabled = True
    assert host.enable(receipt, controls.pin)
    return receipt


def begin(host, session):
    return host.begin_check(session, deadline=time.monotonic() + 60, expires_at=time.time() + 120)


@pytest.fixture
def running():
    controls = Controls()
    host = Supervisor(controls)
    return host, controls, start(host, controls)


def test_restart_lost_receipt_and_explicit_reconciliation(running):
    host, controls, old = running
    work = begin(host, old)
    restarted = Supervisor(controls)
    assert begin(restarted, old) is None
    assert not restarted.enable(old, controls.pin)
    restarted.stop()  # lost reply
    assert not restarted.enable(StopReport(True, True), controls.pin)
    report = restarted.stop()
    assert report.closed and not report.durable
    assert not restarted.enable(report, controls.pin)
    saved = restarted.publish_stop(report)
    with pytest.raises(RegistryError):
        restarted.enable(saved, controls.pin)
    controls.enabled = True
    assert not restarted.enable(saved, controls.pin.model_copy(update={"generation": 2}))
    assert restarted.enable(saved, controls.pin)
    assert not restarted.enable(saved, controls.pin)
    restarted.finish_check(work, passed=True)
    assert restarted.handoffs == 0


def test_matching_result_once_and_failed_result_final(running):
    host, _, session = running
    request = begin(host, session)
    assert request and begin(host, session) is None
    host.finish_check(b"x" * 32, passed=True)
    host.finish_check(request, passed=False)
    host.finish_check(request, passed=True)
    assert host.handoffs == 0
    new = begin(host, session)
    host.finish_check(new, passed=True)
    host.finish_check(new, passed=True)
    assert host.handoffs == 1
    assert host.stop().closed
    assert host.handoffs == 1


@pytest.mark.parametrize("mono,utc", [(100, 5), (5, 100), (100, 0)])
def test_deadline_equality_or_clock_rollback(running, monkeypatch, mono, utc):
    host, _, session = running
    clock = SimpleNamespace(monotonic=lambda: 1.0, time=lambda: 1.0)
    monkeypatch.setattr(supervisor, "time", clock)
    for bad in (0, 1, float("nan"), float("inf")):
        assert host.begin_check(session, deadline=bad, expires_at=100) is None
        assert host.begin_check(session, deadline=100, expires_at=bad) is None
    work = host.begin_check(session, deadline=100, expires_at=100)
    assert work
    clock.monotonic = lambda: mono
    clock.time = lambda: utc
    host.finish_check(work, passed=True)
    assert host.handoffs == 0


def test_publication_failure_never_reopens(running, monkeypatch):
    host, controls, session = running

    def fail():
        raise OSError("storage unavailable")

    report = host.stop()
    with monkeypatch.context() as patch:
        patch.setattr(controls, "stop", fail)
        partial = host.publish_stop(report)
    assert partial.closed and not partial.durable
    assert partial.status == "admission closed, durable stop unconfirmed"
    assert controls.enabled
    assert not host.enable(partial, controls.pin)
    assert begin(host, session) is None
    saved = host.publish_stop(report)
    assert saved.durable and not controls.enabled
    assert begin(host, saved) is None


@pytest.mark.parametrize("operation", ["inspect", "stop"])
def test_stop_supersedes_blocked_management(running, monkeypatch, operation):
    host, controls, session = running
    report = host.stop()
    entered, release = Event(), Event()
    original = getattr(controls, operation)

    def stall(*args, **kwargs):
        result = original(*args, **kwargs)
        entered.set()
        assert release.wait(8)
        return result

    if operation == "inspect":
        report = host.publish_stop(report)
        controls.enabled = True
    monkeypatch.setattr(controls, operation, stall)
    with ThreadPoolExecutor(max_workers=1) as pool:
        if operation == "inspect":
            pending = pool.submit(host.enable, report, controls.pin)
        else:
            pending = pool.submit(host.publish_stop, report)
        try:
            assert entered.wait(5)
            before = time.monotonic()
            latest = host.stop()
            assert latest.closed and time.monotonic() - before < 2
            assert not host.publish_stop(latest).durable
        finally:
            release.set()
        result = pending.result()
    if operation == "inspect":
        assert result is False
    else:
        assert result.durable
        assert not host.enable(result, controls.pin)
    assert begin(host, session) is None
    assert host.publish_stop(latest).durable


def test_unconfirmed_stop_quarantines_even_after_lock_returns(running, monkeypatch):
    host, controls, session = running
    request = begin(host, session)
    monkeypatch.setattr(supervisor, "_STOP_SECONDS", 0.02)
    with host._gate:
        lost = host.stop()
    assert not lost.closed and not lost.durable
    assert lost.status == "stop unconfirmed"
    with pytest.raises(ValueError):
        host.publish_stop(lost)
    host.finish_check(request, passed=True)
    assert host.handoffs == 0
    saved = host.publish_stop(host.stop())
    controls.enabled = True
    assert not host.enable(saved, controls.pin)
    assert begin(host, session) is None


def hold_locks(lock_path, db_path, ready, release, send, request):
    with lock_path.open("a+b") as lock, closing(sqlite3.connect(db_path)) as db:
        lock.seek(0)
        lock_exclusive(lock.fileno())
        db.execute("BEGIN IMMEDIATE")
        ready.set()
        if not release.wait(20):
            raise TimeoutError
        send.send_bytes(request)
        send.close()


def test_stalled_process_cannot_block_stop_or_reuse_epoch(tmp_path, running):
    host, controls, session = running
    request = begin(host, session)
    ctx = multiprocessing.get_context("spawn")
    ready, release = ctx.Event(), ctx.Event()
    receive, send = ctx.Pipe(duplex=False)
    lock_path = tmp_path / "admin.lock"
    db_path = tmp_path / "state.db"
    worker = ctx.Process(
        target=hold_locks, args=(lock_path, db_path, ready, release, send, request)
    )
    worker.start()
    send.close()
    try:
        assert ready.wait(10)
        with lock_path.open("r+b") as other, closing(sqlite3.connect(db_path, timeout=0)) as db:
            with pytest.raises(TimeoutError):
                lock_exclusive(other.fileno(), timeout=0)
            with pytest.raises(sqlite3.OperationalError, match="locked"):
                db.execute("BEGIN IMMEDIATE")
        before = time.monotonic()
        closed = host.stop()
        assert closed.closed and time.monotonic() - before < 2
        assert worker.is_alive()
        assert begin(host, session) is None
        # Portable controls deliberately permit a new session while the old
        # worker is still stalled. Its eventual result must be rejected.
        new = start(host, controls)
        assert begin(host, session) is None
        current = begin(host, new)
        assert current
    finally:
        release.set()
        worker.join(10)
    assert worker.exitcode == 0
    with receive:
        host.finish_check(receive.recv_bytes(), passed=True)
    assert host.handoffs == 0
    host.finish_check(current, passed=True)
    assert host.handoffs == 1


@pytest.fixture
def live(tmp_path):
    if os.name != "posix":
        pytest.skip("POSIX offline administrator permissions")
    admin, state = tmp_path.resolve() / "admin", tmp_path.resolve() / "state"
    for folder in (admin, state):
        folder.mkdir(mode=0o700)
    registry = OfflineRegistry(admin, state / "state.db")
    public = Ed25519PrivateKey.generate().public_key()
    pin = registry.provision(
        public, purpose="dry-run", confirmed=fingerprint(public), operator="test"
    )
    host = Supervisor(registry)
    initial = host.publish_stop(host.stop())
    registry.enable(pin)
    assert host.enable(initial, pin)
    return host, registry, pin, initial


@pytest.mark.parametrize("stage", ["begin", "finish"])
@pytest.mark.parametrize("operation", ["stop", "revoke", "reenable", "rotate"])
def test_direct_registry_change_invalidates_session(live, stage, operation):
    host, registry, pin, session = live
    if stage == "finish":
        request = begin(host, session)
        assert request
    if operation == "revoke":
        registry.revoke(pin, operator="admin")
    elif operation == "rotate":
        new = Ed25519PrivateKey.generate().public_key()
        replacement = registry.rotate(pin, new, confirmed=fingerprint(new), operator="admin")
        registry.enable(replacement)
    else:
        registry.stop()
        if operation == "reenable":
            registry.enable(pin)
    if stage == "begin":
        assert begin(host, session) is None
    else:
        host.finish_check(request, passed=True)
        assert host.handoffs == 0
    if operation == "stop":
        registry.enable(pin)
    assert begin(host, session) is None


def test_real_registry_stop_independent_of_database(live):
    host, registry, pin, initial = live
    admin = registry.control.parent
    with closing(sqlite3.connect(registry.database)) as db:
        db.execute("BEGIN IMMEDIATE")
        with (admin / "admin.lock").open("a+b") as lock:
            lock_exclusive(lock.fileno())
            before = time.monotonic()
            report = host.stop()
            assert report.closed and not report.durable
            assert time.monotonic() - before < 2
            assert not host.publish_stop(report).durable
            assert begin(host, initial) is None
        assert host.publish_stop(report).durable
    assert registry.inspect() == pin
    with pytest.raises(RegistryError):
        registry.inspect(require_enabled=True)


def test_queued_stop_beats_waiting_result(running):
    host, _, session = running
    request = begin(host, session)
    assert request
    with ThreadPoolExecutor(max_workers=2) as pool:
        with host._gate:
            result = pool.submit(host.finish_check, request, passed=True)
            stopping = pool.submit(host.stop)
            deadline = time.monotonic() + 1
            while host._stops.empty() and time.monotonic() < deadline:
                time.sleep(0.001)
            assert not host._stops.empty()
        assert stopping.result().closed
        result.result()
    assert host.handoffs == 0


def test_superseded_receipt_cannot_publish_or_reopen(running):
    host, controls, session = running
    first = host.stop()
    second = host.stop()
    with pytest.raises(ValueError):
        host.publish_stop(first)
    with pytest.raises(ValueError):
        host.publish_stop(session)
    assert controls.enabled
    latest = host.publish_stop(second)
    assert latest.status == "admission closed, durable stop recorded"
    controls.enabled = True
    assert not host.enable(session, controls.pin)
    assert host.enable(latest, controls.pin)


def test_stop_never_waits_for_recovery(running):
    host, _, session = running
    request = begin(host, session)
    host.finish_check(request, passed=True)
    assert host.handoffs == 1
    recovering, release = Event(), Event()

    def recovery():
        recovering.set()
        return release.wait(8)

    with ThreadPoolExecutor(max_workers=1) as pool:
        completion = pool.submit(recovery)
        try:
            assert recovering.wait(5)
            assert host.stop().closed
            assert not completion.done()
            assert begin(host, session) is None
        finally:
            release.set()
        assert completion.result()


@pytest.mark.parametrize("stage", ["begin", "finish"])
@pytest.mark.parametrize("late_failure", [False, True])
def test_stop_bypasses_stalled_refresh_and_old_read_cannot_affect_reopen(
    running, monkeypatch, stage, late_failure
):
    host, controls, session = running
    if stage == "finish":
        work = begin(host, session)
        assert work
    entered, release = Event(), Event()
    original = controls.inspect

    def stall(*, require_enabled):
        value = original(require_enabled=require_enabled)
        entered.set()
        assert release.wait(8)
        if late_failure:
            raise OSError("late read failure")
        return value

    with ThreadPoolExecutor(max_workers=1) as pool:
        try:
            with monkeypatch.context() as patch:
                patch.setattr(controls, "inspect", stall)
                if stage == "finish":
                    delayed = pool.submit(host.finish_check, work, passed=True)
                else:
                    delayed = pool.submit(begin, host, session)
                assert entered.wait(5)
                before = time.monotonic()
                assert host.stop().closed
                assert time.monotonic() - before < 2
            fresh = start(host, controls)
            current = begin(host, fresh)
            assert current
        finally:
            release.set()
        assert delayed.result() is None
    assert host.handoffs == 0
    host.finish_check(current, passed=True)
    assert host.handoffs == 1


@pytest.mark.parametrize("stage", ["begin", "finish"])
def test_failed_refresh_latches_closed(running, monkeypatch, stage):
    host, controls, session = running
    if stage == "finish":
        work = begin(host, session)
        assert work

    def busy(*, require_enabled):
        raise TimeoutError

    with monkeypatch.context() as patch:
        patch.setattr(controls, "inspect", busy)
        if stage == "begin":
            assert begin(host, session) is None
        else:
            host.finish_check(work, passed=True)
    assert host.handoffs == 0
    assert begin(host, session) is None
    assert not host.enable(session, controls.pin)


def test_legacy_control_requires_fresh_enable(live):
    host, registry, pin, session = live
    legacy = registry._load().model_copy(update={"enable_id": None})
    registry.control.write_bytes(legacy.encoded())
    assert registry.inspect(require_enabled=True) == pin
    assert begin(host, session) is None
    saved = host.publish_stop(host.stop())
    registry.enable(pin)
    assert host.enable(saved, pin)
    assert begin(host, saved)
