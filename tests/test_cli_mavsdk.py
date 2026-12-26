"""Phase 4C integration on real disposable registries and the in-memory model."""

import asyncio
import json
import os
import runpy
import socket
import sqlite3
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nightjar import cli, supervised_run
from nightjar import mavsdk_executor as mav
from nightjar.approval import ApprovalError, build_approval_payload, sign_approval
from nightjar.audit_chain import MAX_LINE, verify_audit
from nightjar.key_registry import OfflineRegistry, fingerprint
from nightjar.policy import PolicyLimits
from nightjar.registry_approval import EnvelopeV2, PayloadV2
from nightjar.simulation import Simulation, simulation_home


def reopen(c):
    c.session = c.host.publish_stop(c.host.stop())
    c.registry.enable(c.pin)
    assert c.host.enable(c.session, c.pin)


@pytest.fixture
def c(tmp_path, ledger, monkeypatch):
    if os.name != "posix":
        pytest.skip("POSIX registry")
    admin = tmp_path / "admin"
    state = tmp_path / "state"
    for directory in (admin, state):
        directory.mkdir(mode=0o700)
    registry = OfflineRegistry(admin, state / "registry.db")
    key = Ed25519PrivateKey.generate()
    pub = key.public_key()
    pin = registry.provision(pub, purpose="mavsdk-sim", confirmed=fingerprint(pub), operator="test")
    path = tmp_path / "mission.json"
    proposal = json.loads(Path("missions/mavsdk_simulation_mission.json").read_bytes())
    del proposal["actions"][1]
    path.write_text(json.dumps(proposal))
    mission = cli.load_mission(path)
    ctx = SimpleNamespace(
        registry=registry,
        pin=pin,
        host=mav.SimulationHost(registry),
        mission=mission,
        proposal=path.read_bytes(),
        ledger=ledger,
        key=key,
        log=ledger.parent / f"{mission.mission_id}.jsonl",
        model=Simulation(),
    )
    reopen(ctx)
    body = build_approval_payload(
        mission=mission,
        limits=PolicyLimits(),
        executor="mavsdk-sim",
        home=simulation_home(),
        ttl_seconds=300,
    )
    ctx.legacy = sign_approval(key, body).model_dump_json().encode()
    payload = PayloadV2(
        **body.model_dump(),
        approval_version="nightjar-approval-v2",
        installation_id=str(pin.installation_id),
        key_id=pin.key_id,
    )
    ctx.data = (
        EnvelopeV2(payload=payload, signature_b64=sign_approval(key, payload).signature_b64)
        .model_dump_json()
        .encode()
    )
    approval = tmp_path / "approval.json"
    approval.write_bytes(ctx.data)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "nightjar",
            "run",
            str(path),
            "--executor",
            "mavsdk-sim",
            "--approval-file",
            str(approval),
            "--in-process",
        ],
    )
    monkeypatch.setattr(supervised_run, "_endpoint", lambda: tmp_path / "dry-run.sock")
    monkeypatch.setattr(mav, "Simulation", lambda: ctx.model)
    return ctx


def run(c):
    return c.host.run(c.session, c.proposal, c.data)


def count(c):
    with closing(sqlite3.connect(c.registry.database)) as db:
        return db.execute("SELECT count(*) FROM consumed_approvals").fetchone()[0]


def reason(c):
    return json.loads(c.ledger.read_text().splitlines()[-1])["details"]["reason_code"]


def test_simulation_socket(c, capsys):
    with supervised_run.listener(c.host, c.session) as serve, ThreadPoolExecutor(1) as pool:
        job = pool.submit(serve)
        assert cli.main() == 0
        job.result(timeout=5)
    assert "No PX4 connection" in capsys.readouterr().out
    assert c.host.handoffs == 2 and c.model.phase == "ground"


@pytest.mark.parametrize("transport", ["direct", "socket"])
def test_oversized_audit_tail_returns_execution_failure(c, transport):
    c.log.parent.mkdir(parents=True, exist_ok=True)
    damaged = b"x" * (MAX_LINE + 1)
    c.log.write_bytes(damaged)

    if transport == "socket":
        with supervised_run.listener(c.host, c.session) as serve, ThreadPoolExecutor(1) as pool:
            job = pool.submit(serve)
            code = supervised_run.submit(c.proposal, c.data, simulation=True)
            job.result(timeout=5)
    else:
        code = run(c)

    assert code == 5
    assert count(c) == 1
    assert c.host.handoffs == 0 and c.model.phase == "ground"
    assert c.log.read_bytes() == damaged

    assert run(c) == 4 and reason(c) == "approval_replay"
    assert count(c) == 1 and c.host.handoffs == 0
    assert c.log.read_bytes() == damaged


def test_unexpected_simulation_value_error_still_propagates(c, monkeypatch):
    def unexpected():
        raise ValueError("unexpected model failure")

    monkeypatch.setattr(mav, "Simulation", unexpected)
    with pytest.raises(ValueError, match="unexpected model failure"):
        run(c)


def test_completed_and_replay(c):
    assert run(c) == 0 and count(c) == 1
    assert c.host.handoffs == 2 and c.model.phase == "ground"
    assert run(c) == 4 and reason(c) == "approval_replay"
    assert c.host.handoffs == 2
    with c.log.open("rb") as stream:
        verify_audit(stream)
    records = list(map(json.loads, c.log.read_text().splitlines()))
    assert records[0]["details"]["simulation_only"]
    assert records[0]["details"]["installation_purpose"] == c.pin.purpose
    assert records[0]["details"]["key_id"] == c.pin.key_id
    assert records[-1]["event"] == "mission_completed"


def test_no_legacy_or_unsigned_dispatch(c):
    with pytest.raises(TypeError):
        mav.MavsdkExecutor(public_key=c.key.public_key(), nonce_store=None)
    assert c.host.run(c.session, c.proposal, c.legacy) == 4
    assert reason(c) == "approval_invalid"
    assert not c.log.exists() and not count(c)


@pytest.mark.parametrize(
    "script", ["acceptance_v1", "acceptance_failure_adapter", "px4_acceptance_harness"]
)
def test_legacy_launchers_retired(script):
    assert runpy.run_path(f"scripts/{script}.py")["main"]() == 4


def test_unsupported_before_reservation(c):
    assert c.host.run(c.session, Path("missions/example_mission.json").read_bytes(), c.data) == 4
    assert reason(c) == "unsupported_action" and count(c) == 0


@pytest.mark.parametrize("stage", ["before_arm", "before_takeoff"])
@pytest.mark.parametrize("change", ["stop", "revoke", "reenable", "row", "deadline", "expiry"])
def test_timing_and_authority_at_both_transitions(c, monkeypatch, stage, change):
    original = mav.MavsdkExecutor._verify_home

    def intercept(self, *args, **kwargs):
        original(self, *args, **kwargs)
        if (kwargs["phase"] == "pre_arm") != (stage == "before_arm"):
            return
        if change == "stop":
            assert c.host.stop().closed
        elif change == "revoke":
            c.registry.revoke(c.pin, operator="test")
        elif change == "reenable":
            c.registry.stop()
            c.registry.enable(c.pin)
        elif change == "row":
            with closing(sqlite3.connect(c.registry.database, isolation_level=None)) as db:
                db.execute("UPDATE consumed_approvals SET executor='dry-run'")
        else:
            pending = c.host._pending
            clock = SimpleNamespace(monotonic=time.monotonic, time=time.time)
            if change == "deadline":
                clock.monotonic = lambda: pending.deadline
            else:
                clock.time = lambda: pending.expires_at
            monkeypatch.setattr(supervised_run, "time", clock)

    monkeypatch.setattr(mav.MavsdkExecutor, "_verify_home", intercept)
    assert run(c) == 4 and reason(c) == "admission_closed"
    assert count(c) == 1 and c.model.phase == "ground"
    assert c.host.handoffs == (0 if stage == "before_arm" else 1)
    last = json.loads(c.log.read_text().splitlines()[-1])
    assert last["event"] == "mission_failed"
    assert last["details"]["recovery_status"] == (
        "not_required" if stage == "before_arm" else "disarm_accepted"
    )


def test_recovery_independent_of_registry_and_new_session(c, monkeypatch):
    async def lost_ack():
        assert c.model.phase == "air"
        reopen(c)
        assert await asyncio.to_thread(run, c) == 4
        c.registry.database.rename(c.registry.database.with_suffix(".offline"))
        raise mav.MavsdkExecutorError("Lost acknowledgement")

    monkeypatch.setattr(c.model, "acknowledge_takeoff", lost_ack)
    assert run(c) == 5
    assert c.model.phase == "ground"
    assert (
        json.loads(c.log.read_text().splitlines()[-1])["details"]["recovery_status"]
        == "landing_confirmed"
    )


def test_stop_does_not_wait_for_stalled_acknowledgement(c, monkeypatch):
    entered, release = Event(), Event()

    async def delayed():
        entered.set()
        assert await asyncio.to_thread(release.wait, 5)

    monkeypatch.setattr(c.model, "acknowledge_arm", delayed)
    with ThreadPoolExecutor(1) as pool:
        job = pool.submit(run, c)
        try:
            assert entered.wait(3)
            start = time.monotonic()
            assert c.host.stop().closed and time.monotonic() - start < 2
            reopen(c)
        finally:
            release.set()
        assert job.result(timeout=4) == 4
    assert c.host.handoffs == 1 and count(c) == 1 and c.model.phase == "ground"


@pytest.mark.parametrize(
    "error,code,why",
    [
        (ApprovalError, 4, "approval_invalid"),
        (mav.UnsupportedMavsdkActionError, 4, "unsupported_action"),
        (mav.HomeUnavailableError, 6, "home_unavailable"),
        (mav.HomeMismatchError, 7, "home_mismatch"),
        (mav.MavsdkPolicyRejectedError, 4, "mavsdk_policy_rejected"),
        (mav.MavsdkExecutorError, 5, None),
    ],
)
def test_refusal_codes(c, monkeypatch, error, code, why):
    def fail(*args, **kwargs):
        raise error("private-value")

    monkeypatch.setattr(mav.MavsdkExecutor, "execute", fail)
    assert run(c) == code
    if why is None:
        assert not c.ledger.exists()
    else:
        assert reason(c) == why and "private-value" not in c.ledger.read_text()


def test_stalled_setup_deadline_is_not_reset(c, monkeypatch):
    async def stall(**kwargs):
        await asyncio.Event().wait()

    monkeypatch.setattr(c.model, "connect", stall)
    monkeypatch.setattr(supervised_run, "MAVSDK_RESERVE_SECONDS", 0.1)
    assert run(c) == 5
    assert count(c) == 1 and c.host.handoffs == 0 and c.model.phase == "ground"
    assert json.loads(c.log.read_text().splitlines()[-1])["event"] == "mission_failed"


@pytest.mark.parametrize("prior", [0, 1], ids=["before-arm", "before-takeoff"])
def test_stop_with_registry_check_blocked(c, monkeypatch, prior):
    """Local stop wins even while the registry lock prevents durable publication."""
    entered, release = Event(), Event()
    original = supervised_run.confirmed_reservation

    @contextmanager
    def stalled(*args):
        with original(*args) as binding:
            if c.host.handoffs == prior:
                entered.set()
                assert release.wait(5)
            yield binding

    monkeypatch.setattr(supervised_run, "confirmed_reservation", stalled)
    with ThreadPoolExecutor(1) as pool:
        future = pool.submit(run, c)
        try:
            assert entered.wait(3)
            start = time.monotonic()
            assert c.host.stop().closed and time.monotonic() - start < 2
        finally:
            release.set()
        assert future.result(timeout=4) == 4
    assert reason(c) == "admission_closed" and count(c) == 1
    assert c.host.handoffs == prior and c.model.phase == "ground"


def test_home_changed_after_first_transition(c, monkeypatch):
    async def changed():
        home = simulation_home()
        if c.model.phase == "armed":
            home = home.model_copy(update={"absolute_altitude_m": 1000.0})
        yield home

    monkeypatch.setattr(c.model, "home", changed)
    assert run(c) == 7 and reason(c) == "home_mismatch"
    assert count(c) == 1 and c.host.handoffs == 1 and c.model.phase == "ground"


def test_stop_after_takeoff_does_not_cancel_landing(c, monkeypatch):
    async def stopped():
        assert c.model.phase == "air"
        assert c.host.stop().closed
        c.registry.database.rename(c.registry.database.with_suffix(".offline"))

    monkeypatch.setattr(c.model, "acknowledge_takeoff", stopped)
    assert run(c) == 0 and c.model.phase == "ground"
    assert c.host.handoffs == 2


@pytest.mark.parametrize(
    "executor,flag", [("mavsdk", True), ("mavsdk", False), ("mavsdk-sim", False), ("dry-run", True)]
)
def test_flag_cannot_select_a_different_executor(c, executor, flag, monkeypatch):
    sys.argv[4] = executor
    if not flag:
        sys.argv.pop()
    monkeypatch.setattr(
        supervised_run, "submit", lambda *a, **kw: pytest.fail("unexpected submission")
    )
    assert cli.main() == 4 and reason(c) == "executor_disabled"
    assert count(c) == 0 and not c.log.exists()


def test_wrong_host_cannot_enable_even_after_fresh_session(c):
    other = supervised_run.DryRunHost(c.registry)
    saved = other.publish_stop(other.stop())
    c.registry.enable(c.pin)
    assert not other.enable(saved, c.pin)
    assert run(c) == 4 and reason(c) == "admission_closed"
    assert not count(c)
    reopen(c)
    assert run(c) == 0
    assert json.loads(c.log.read_text().splitlines()[0])["details"]["executor"] == "mavsdk-sim"


def test_queued_socket_request_cannot_cross_session(c):
    """Queue the complete request before stop. Only accept it after re-enable."""
    endpoint = supervised_run._endpoint().with_name("simulation.sock")
    with (
        supervised_run.listener(c.host, c.session) as serve,
        socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client,
    ):
        client.settimeout(5)
        client.connect(str(endpoint))
        client.sendall(len(c.proposal).to_bytes(4, "big") + c.proposal + c.data)
        client.shutdown(socket.SHUT_WR)
        reopen(c)
        serve()
        assert client.recv(1) == bytes([4])
    assert reason(c) == "admission_closed"
    assert count(c) == c.host.handoffs == 0
    assert not c.log.exists() and c.model.phase == "ground"
    # Only an explicit new submission can use this still-unspent approval.
    assert run(c) == 0 and count(c) == 1 and c.host.handoffs == 2


@pytest.mark.parametrize("prior", [0, 1], ids=["before-arm", "before-takeoff"])
@pytest.mark.parametrize("pause", ["before-check", "stale-confirmation"])
def test_delayed_handoff_cannot_cross_session(c, monkeypatch, prior, pause):
    """A delayed worker cannot reuse authority from an earlier session."""
    waiting, resume = Event(), Event()
    original = supervised_run.confirmed_reservation

    def wait_for_new_session():
        waiting.set()
        assert resume.wait(10)

    @contextmanager
    def delay(*args):
        if c.host.handoffs == prior:
            if pause == "stale-confirmation":
                # Fault injection only. Release the real lock early so the entire
                # session can change before the gate receives the old binding.
                with original(*args) as old_binding:
                    pass
                wait_for_new_session()
                yield old_binding
                return
            wait_for_new_session()
        with original(*args) as binding:
            yield binding

    monkeypatch.setattr(supervised_run, "confirmed_reservation", delay)
    with ThreadPoolExecutor(1) as pool:
        job = pool.submit(run, c)
        try:
            assert waiting.wait(5)
            assert count(c) == 1
            assert c.model.phase == ("armed" if prior else "ground")
            start = time.monotonic()
            stopped = c.host.stop()
            assert stopped.closed and time.monotonic() - start < 2
            c.session = c.host.publish_stop(stopped)
            c.registry.enable(c.pin)
            assert c.host.enable(c.session, c.pin)
        finally:
            resume.set()
        assert job.result(timeout=5) == 4
    assert reason(c) == "admission_closed"
    assert c.host.handoffs == prior and c.model.phase == "ground"
    last = json.loads(c.log.read_text().splitlines()[-1])
    assert last["event"] == "mission_failed"
    assert last["details"]["recovery_status"] == ("disarm_accepted" if prior else "not_required")
    assert run(c) == 4 and reason(c) == "approval_replay"
    assert count(c) == 1 and c.host.handoffs == prior


def test_lost_ack_and_failed_recovery_cannot_claim_completion(c, monkeypatch):
    async def lost_ack():
        assert c.host.stop().closed
        raise mav.MavsdkExecutorError("Lost acknowledgement")

    async def failed_recovery():
        raise TimeoutError("No recovery confirmation")

    monkeypatch.setattr(c.model, "acknowledge_takeoff", lost_ack)
    monkeypatch.setattr(c.model, "land", failed_recovery)
    assert run(c) == 5
    assert c.host.handoffs == 2 and count(c) == 1
    assert c.model.phase == "air"
    with c.log.open("rb") as stream:
        verify_audit(stream)
    records = list(map(json.loads, c.log.read_text().splitlines()))
    assert all(record["event"] != "mission_completed" for record in records)
    assert records[-1]["event"] == "mission_failed"
    details = records[-1]["details"]
    assert details["error"] == "Lost acknowledgement"
    assert details["recovery_status"] == "failed"
    assert details["recovery_error_type"] == "TimeoutError"


def test_simulation_rejects_extreme_holds_before_reservation(c, huge_holds):
    assert c.host.run(c.session, json.dumps(huge_holds).encode(), c.data) == 2
    assert reason(c) == "mission_load_error"
    assert count(c) == 0 and c.host.handoffs == 0
    assert c.model.phase == "ground"
