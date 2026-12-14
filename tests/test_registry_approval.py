import base64
import json
import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Event
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nightjar import registry_approval as v2
from nightjar.approval import ApprovalError, build_approval_payload
from nightjar.authorization import ApprovalPolicyError
from nightjar.home import snapshot_from_telemetry
from nightjar.key_registry import OfflineRegistry, RegistryError, fingerprint
from nightjar.models import Mission
from nightjar.policy import PolicyLimits
from nightjar.replay import ApprovalReplayError
from nightjar.security import canonical_json_bytes

NOW = 1_800_000_000
HOME = snapshot_from_telemetry(latitude_deg=45, longitude_deg=-122, absolute_altitude_m=42)
LIMITS = PolicyLimits()


def mission(altitude=5):
    return Mission.model_validate(
        {
            "mission_id": str(uuid4()),
            "description": "Registry test",
            "actions": [{"type": "takeoff", "altitude_m": altitude}, {"type": "land"}],
        }
    )


def signed(key, installation, proposal, **fields):
    payload = build_approval_payload(
        mission=proposal,
        limits=LIMITS,
        executor="mavsdk-sim",
        home=HOME,
        now_unix=NOW,
        ttl_seconds=120,
    ).model_dump()
    payload.update(
        approval_version="nightjar-approval-v2",
        installation_id=str(installation),
        key_id=fingerprint(key.public_key()),
    )
    payload.update(fields)
    signature = key.sign(canonical_json_bytes(payload))
    return canonical_json_bytes(
        {"payload": payload, "signature_b64": base64.b64encode(signature).decode()}
    )


def test_archive_checks_signature_and_id():
    key = Ed25519PrivateKey.generate()
    data = signed(key, uuid4(), mission())
    assert v2.inspect_signature(data, key.public_key()) is None
    with pytest.raises(ApprovalError):
        v2.inspect_signature(data, Ed25519PrivateKey.generate().public_key())
    with pytest.raises(ApprovalError):
        v2.inspect_signature(data.replace(b"mavsdk-sim", b"dry-run"), key.public_key())


@pytest.fixture
def setup(tmp_path, monkeypatch, request):
    if os.name != "posix":
        pytest.skip("POSIX administrator controls required")
    admin, state = tmp_path / "admin", tmp_path / "state"
    for directory in [admin, state]:
        directory.mkdir(mode=0o700)
    reg = OfflineRegistry(admin, state / "registry.db")
    key = Ed25519PrivateKey.generate()
    pin = reg.provision(
        key.public_key(),
        purpose=getattr(request, "param", "mavsdk-sim"),
        confirmed=fingerprint(key.public_key()),
        operator="admin",
    )
    reg.enable(pin)
    monkeypatch.setattr(v2, "time", lambda: NOW)
    return reg, key, pin, mission()


def reserve(reg, data, m, executor="mavsdk-sim"):
    return v2.reserve_approval(
        registry=reg, data=data, mission=m, limits=LIMITS, expected_executor=executor
    )


def rows(reg):
    with closing(sqlite3.connect(reg.database)) as db:
        return db.execute("SELECT nonce,key_id FROM consumed_approvals ORDER BY rowid").fetchall()


def test_tampering_and_invalid_inputs(setup):
    reg, key, pin, m = setup
    data = signed(key, pin.installation_id, m)
    other = Ed25519PrivateKey.generate()
    for field, value in {
        "approval_version": "v1",
        "installation_id": str(uuid4()),
        "key_id": "0" * 64,
        "issued_at_unix": NOW - 1,
        "expires_at_unix": NOW + 119,
        "nonce": "x" * 32,
        "mission_sha256": "0" * 64,
        "policy_sha256": "0" * 64,
        "executor": "dry-run",
        "home_altitude_mm": 2,
        "frame_id": "other",
        "home_sha256": "0" * 64,
        "home_latitude_e7": 1,
        "home_longitude_e7": 1,
        "public_key": "embedded",
    }.items():
        changed = json.loads(data)
        changed["payload"][field] = value
        with pytest.raises((ApprovalError, RegistryError)):
            reserve(reg, canonical_json_bytes(changed), m)
    legacy = json.loads(data)
    for field in ("approval_version", "installation_id", "key_id"):
        del legacy["payload"][field]
    for bad in [
        canonical_json_bytes(legacy),
        data + b" " * 8192,
        b"\xff",
        b"[" * 2000,
        data.replace(b'{"payload"', b'{"url":"other","payload"'),
        data.replace(b'{"payload"', b'{"payload":{},"payload"'),
        data.replace(b'"executor":', b'"executor":"mavsdk-sim","executor":'),
        signed(other, pin.installation_id, m),
        signed(other, pin.installation_id, m, key_id=pin.key_id),
        signed(key, uuid4(), m),
        signed(key, pin.installation_id, m, issued_at_unix=str(NOW)),
        signed(key, pin.installation_id, m, expires_at_unix=NOW + 301),
        signed(key, pin.installation_id, m, issued_at_unix=NOW + 31),
        signed(key, pin.installation_id, m, home_altitude_mm=1),
        signed(key, pin.installation_id, m, frame_id="bogus"),
    ]:
        with pytest.raises((ApprovalError, RegistryError)):
            reserve(reg, bad, m)
    with pytest.raises(ApprovalError):
        reserve(reg, data, mission())
    with pytest.raises(ApprovalError):
        reserve(reg, data, m, "dry-run")
    denied = mission(1000)
    with pytest.raises(ApprovalPolicyError):
        reserve(reg, signed(key, pin.installation_id, denied), denied)
    assert rows(reg) == []


def rotate(reg, pin, key):
    new = reg.rotate(
        pin, key.public_key(), confirmed=fingerprint(key.public_key()), operator="admin"
    )
    reg.enable(new)
    return new


def test_rotation_and_recovery(setup):
    reg, a, pin, m = setup
    issue = pin.installation_id
    old = signed(a, issue, m)
    spent = reserve(reg, signed(a, issue, m), m)
    b = Ed25519PrivateKey.generate()
    second = rotate(reg, pin, b)
    with pytest.raises(RegistryError):
        reserve(reg, old, m)
    v2.inspect_signature(old, a.public_key())
    with pytest.raises(ApprovalReplayError):
        reserve(reg, signed(b, issue, m, nonce=spent.nonce), m)
    fresh = signed(b, issue, m)
    accepted = reserve(reg, fresh, m)
    with pytest.raises(ApprovalReplayError):
        reserve(reg, fresh, m)
    revoked = reg.revoke(second, operator="admin")
    backdated = signed(b, issue, m, issued_at_unix=NOW - 1)
    with pytest.raises(RegistryError):
        reserve(reg, backdated, m)
    with pytest.raises(RegistryError):
        rotate(reg, revoked, b)
    c = Ed25519PrivateKey.generate()
    third = rotate(reg, revoked, c)
    with pytest.raises(RegistryError):
        reserve(reg, backdated, m)
    last = reserve(reg, signed(c, issue, m), m)
    assert rows(reg) == [
        (spent.nonce, pin.key_id),
        (accepted.nonce, second.key_id),
        (last.nonce, third.key_id),
    ]


@pytest.mark.parametrize("left", [99, 100, 100.001, 101])
def test_lifetime_after_lock(setup, monkeypatch, left):
    reg, key, pin, m = setup
    data = signed(key, pin.installation_id, m)
    clock = iter([NOW, NOW + 120 - left])
    monkeypatch.setattr(v2, "time", lambda: next(clock))
    if left > 100:
        reserve(reg, data, m)
    else:
        with pytest.raises(ApprovalError):
            reserve(reg, data, m)
    assert len(rows(reg)) == int(left > 100)


@pytest.mark.parametrize("setup", ["dry-run"], indirect=True)
def test_expired_after_nonce_rollback(setup, monkeypatch):
    reg, key, pin, m = setup
    data = signed(key, pin.installation_id, m, executor="dry-run")
    monkeypatch.setattr(v2, "time", lambda: NOW + 119.99)
    reserve(reg, data, m, "dry-run")
    with closing(sqlite3.connect(reg.database, isolation_level=None)) as db:
        db.execute("DELETE FROM consumed_approvals")
    monkeypatch.setattr(v2, "time", lambda: NOW + 120)
    with pytest.raises(ApprovalError):
        reserve(reg, data, m, "dry-run")
    assert rows(reg) == []


def test_storage_failure_and_missing_database(setup):
    reg, key, pin, m = setup
    data = signed(key, pin.installation_id, m)
    with closing(sqlite3.connect(reg.database)) as db:
        db.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            reserve(reg, data, m)
        db.rollback()
    assert rows(reg) == []
    reg.database.unlink()
    with pytest.raises(RegistryError):
        reserve(reg, data, m)
    assert not reg.database.exists()


@pytest.mark.parametrize("revoke_first", [True, False])
def test_revoke_race(setup, monkeypatch, revoke_first):
    reg, key, pin, m = setup
    data = signed(key, pin.installation_id, m)
    paused, release, started = Event(), Event(), Event()
    hook = "verify_approval" if revoke_first else "_reserve"
    original = getattr(v2, hook)

    def pause(*args, **kwargs):
        result = original(*args, **kwargs)
        paused.set()
        assert release.wait(5)
        return result

    def revoke():
        started.set()
        return reg.revoke(pin, operator="admin")

    monkeypatch.setattr(v2, hook, pause)
    with ThreadPoolExecutor(max_workers=2) as pool:
        attempt = pool.submit(reserve, reg, data, m)
        try:
            assert paused.wait(5)
            change = pool.submit(revoke)
            assert started.wait(5)
            if revoke_first:
                assert change.result(timeout=3).key_id is None
            else:
                assert rows(reg) == []
        finally:
            release.set()
        if revoke_first:
            with pytest.raises(RegistryError):
                attempt.result()
            assert rows(reg) == []
        else:
            attempt.result()
            assert rows(reg) == [(json.loads(data)["payload"]["nonce"], pin.key_id)]
        assert change.result().key_id is None


@pytest.mark.parametrize("setup", ["dry-run"], indirect=True)
def test_lock_wait_crosses_expiry(setup, monkeypatch):
    reg, key, pin, m = setup
    data = signed(key, pin.installation_id, m, executor="dry-run")
    begin = Event()
    original = v2._immediate

    def traced(db):
        db.set_trace_callback(lambda sql: begin.set() if sql == "BEGIN IMMEDIATE" else None)
        return original(db)

    monkeypatch.setattr(v2, "_immediate", traced)
    with (
        ThreadPoolExecutor(max_workers=1) as pool,
        closing(sqlite3.connect(reg.database)) as writer,
    ):
        writer.execute("BEGIN IMMEDIATE")
        attempt = pool.submit(reserve, reg, data, m, "dry-run")
        assert begin.wait(5)
        monkeypatch.setattr(v2, "time", lambda: NOW + 120)
        writer.rollback()
        with pytest.raises(ApprovalError, match="remaining lifetime"):
            attempt.result()
    assert rows(reg) == []


def test_failed_commit_rolls_back(setup, monkeypatch):
    reg, key, pin, m = setup
    data = signed(key, pin.installation_id, m)
    original = v2._reserve

    def deny_commit(db, payload):
        original(db, payload)
        db.set_authorizer(
            lambda action, op, *_: (
                sqlite3.SQLITE_DENY
                if action == sqlite3.SQLITE_TRANSACTION and op == "COMMIT"
                else sqlite3.SQLITE_OK
            )
        )

    monkeypatch.setattr(v2, "_reserve", deny_commit)
    with pytest.raises(sqlite3.DatabaseError):
        reserve(reg, data, m)
    assert rows(reg) == []


def test_nonce_deleting_trigger_refused(setup):
    reg, key, pin, m = setup
    with closing(sqlite3.connect(reg.database)) as db:
        db.execute("""CREATE TRIGGER erase AFTER INSERT ON consumed_approvals
                    BEGIN DELETE FROM consumed_approvals; END""")
    with pytest.raises(RegistryError, match="trigger"):
        reserve(reg, signed(key, pin.installation_id, m), m)


def test_mavsdk_is_archive_only_even_with_the_same_key_and_installation(setup):
    reg, key, pin, m = setup
    sim = signed(key, pin.installation_id, m)
    old = signed(
        key, pin.installation_id, m, executor="mavsdk", nonce=json.loads(sim)["payload"]["nonce"]
    )
    for data in (sim, old):
        v2.inspect_signature(data, key.public_key())
    for data, target in ((sim, "mavsdk"), (old, "mavsdk-sim"), (old, "mavsdk"), (sim, "dry-run")):
        with pytest.raises(ApprovalError):
            reserve(reg, data, m, target)
    for data, source, target in ((sim, b"mavsdk-sim", b"mavsdk"), (old, b"mavsdk", b"mavsdk-sim")):
        changed = data.replace(source, target)
        with pytest.raises(ApprovalError, match="signature"):
            v2.inspect_signature(changed, key.public_key())
        with pytest.raises(ApprovalError):
            reserve(reg, changed, m, target.decode())
    assert not rows(reg)
    assert reserve(reg, sim, m).executor == "mavsdk-sim"
    assert len(rows(reg)) == 1


@pytest.mark.parametrize("setup", ["dry-run", "mavsdk-sim"], indirect=True)
def test_cross_purpose_valid_signature_never_spends(setup):
    reg, key, pin, m = setup
    wrong = "dry-run" if pin.purpose == "mavsdk-sim" else "mavsdk-sim"
    data = signed(key, pin.installation_id, m, executor=wrong)
    v2.inspect_signature(data, key.public_key())
    with pytest.raises(ApprovalError, match="purpose"):
        reserve(reg, data, m, wrong)
    assert not rows(reg)
    correct = signed(
        key,
        pin.installation_id,
        m,
        executor=pin.purpose,
        nonce=json.loads(data)["payload"]["nonce"],
    )
    assert reserve(reg, correct, m, pin.purpose).executor == pin.purpose
