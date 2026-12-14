import hashlib
import multiprocessing
import os
import sqlite3
from contextlib import closing

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from nightjar import key_registry as keys
from nightjar.key_registry import OfflineRegistry, RegistryError, fingerprint


def public():
    return Ed25519PrivateKey.generate().public_key()


def rotate(reg, old, new):
    return reg.rotate(old, new, confirmed=fingerprint(new), operator="reviewer")


@pytest.fixture
def empty(tmp_path):
    if os.name != "posix":
        pytest.skip("Private administrator directories require POSIX permissions")
    admin = tmp_path / "admin"
    state = tmp_path / "state"
    admin.mkdir(mode=0o700)
    state.mkdir(mode=0o700)
    return OfflineRegistry(admin, state / "state.sqlite3")


@pytest.fixture
def registry(empty):
    key = public()
    pin = empty.provision(key, purpose="dry-run", confirmed=fingerprint(key), operator="admin")
    assert pin.generation == 1
    with pytest.raises(RegistryError):
        empty.inspect(require_enabled=True)
    empty.enable(pin)
    assert empty.inspect(require_enabled=True) == pin
    return empty, key, pin


def test_enrollment_requires_confirmed_public_key(empty):
    key = public()
    assert fingerprint(key) == hashlib.sha256(key.public_bytes_raw()).hexdigest()
    with pytest.raises(RegistryError):
        fingerprint(X25519PrivateKey.generate().public_key())
    for value in ("", "ABC", "0" * 64, fingerprint(public())):
        with pytest.raises(RegistryError):
            empty.provision(key, purpose="dry-run", confirmed=value, operator="admin")
    assert not empty.database.exists()
    empty.database.touch()
    with pytest.raises(FileExistsError):
        empty.provision(key, purpose="dry-run", confirmed=fingerprint(key), operator="admin")
    assert empty.database.stat().st_size == 0


def test_rotation_revocation_and_recovery(registry):
    reg, a, first = registry
    b = public()
    second = rotate(reg, first, b)
    assert second.key_id == fingerprint(b)
    with pytest.raises(RegistryError):
        reg.inspect(require_enabled=True)
    reg.enable(second)
    with pytest.raises(RegistryError):
        reg.revoke(first, operator="stale")
    assert reg.inspect(require_enabled=True) == second
    third = reg.revoke(second, operator="admin")
    assert third.key_id is None
    with pytest.raises(RegistryError):
        reg.enable(third)
    for old in (a, b):
        with pytest.raises(RegistryError, match="previously"):
            rotate(reg, third, old)
    fourth = rotate(reg, third, public())
    reg.enable(fourth)
    assert reg.inspect(require_enabled=True) == fourth
    assert {pin.purpose for pin in (first, second, third, fourth)} == {"dry-run"}
    assert fourth.installation_id == first.installation_id
    with closing(sqlite3.connect(reg.database)) as db:
        assert db.execute("SELECT operation FROM key_changes ORDER BY generation").fetchall() == [
            ("enroll",),
            ("rotate",),
            ("revoke",),
            ("enroll",),
        ]
        assert db.execute("SELECT key_id FROM consumed_approvals").fetchall() == []


@pytest.mark.parametrize("after_commit", [False, True])
def test_interrupted_change_only_rolls_forward(registry, monkeypatch, after_commit):
    reg, _, first = registry
    new = public()
    insert = keys._insert

    def fail(*args):
        if not after_commit:
            insert(*args)
        raise OSError("simulated interruption")

    with monkeypatch.context() as patch:
        if after_commit:
            patch.setattr(reg, "_verify", fail)
        else:
            patch.setattr(keys, "_insert", fail)
        with pytest.raises(OSError):
            rotate(reg, first, new)
    reg = OfflineRegistry(reg.control.parent, reg.database)
    target = reg.pending()
    assert target.purpose == first.purpose
    assert target.key_id == fingerprint(new)
    with closing(sqlite3.connect(reg.database)) as db:
        assert keys._read(db) == (target if after_commit else first)
    with pytest.raises(RegistryError):
        reg.inspect()
    with pytest.raises(RegistryError):
        reg.reconcile(first)
    reg.reconcile(target)
    assert reg.inspect() == target
    assert reg.pending() is None
    with pytest.raises(RegistryError):
        reg.inspect(require_enabled=True)


def test_restore_before_revocation(registry):
    reg, _, first = registry
    before = reg.database.read_bytes()
    reg.revoke(first, operator="admin")
    reg.database.write_bytes(before)
    with pytest.raises(RegistryError, match="mismatch"):
        reg.inspect()


def test_simulator_replaces_key_and_fingerprint(registry):
    reg, _, _ = registry
    other = public()
    with closing(sqlite3.connect(reg.database)) as db:
        db.execute(
            "UPDATE key_changes SET new_id=?,public_key=?",
            (fingerprint(other), other.public_bytes_raw()),
        )
        db.commit()
    with pytest.raises(RegistryError, match="pin mismatch"):
        reg.inspect(require_enabled=True)


def test_control_permissions_and_duplicates(registry):
    reg, _, _ = registry
    reg.control.chmod(0o644)
    with pytest.raises(RegistryError):
        reg.inspect()
    reg.control.chmod(0o600)
    reg.control.write_bytes(b'{"enabled":true,' + reg.control.read_bytes()[1:])
    with pytest.raises(RegistryError):
        reg.inspect()


def test_missing_database_never_created(registry):
    reg, _, _ = registry
    reg.database.unlink()
    with pytest.raises(RegistryError):
        reg.inspect()
    assert not reg.database.exists()


def test_refuses_changed_journal_mode(registry):
    reg, _, _ = registry
    with closing(sqlite3.connect(reg.database)) as db:
        db.execute("PRAGMA journal_mode=DELETE")
    with pytest.raises(RegistryError, match="WAL"):
        reg.inspect()
    reg.database.unlink()


def test_full_required_on_each_connection(registry, monkeypatch):
    reg, _, _ = registry
    connect = sqlite3.connect

    class IgnoreFull(sqlite3.Connection):
        def execute(self, sql, *params):
            if sql == "PRAGMA synchronous=FULL":
                sql = "PRAGMA synchronous=NORMAL"
            return super().execute(sql, *params)

    opened = []

    def altered(*args, **kwargs):
        opened.append(connect(*args, factory=IgnoreFull, **kwargs))
        return opened[-1]

    monkeypatch.setattr(sqlite3, "connect", altered)
    with pytest.raises(RegistryError, match="FULL"):
        reg.inspect()
    with pytest.raises(sqlite3.ProgrammingError):
        opened[0].execute("SELECT 1")


def hold(path, ready, release):
    with keys._admin_lock(path):
        ready.set()
        release.wait(15)


def test_admin_contention_cross_process(tmp_path):
    path = tmp_path / "admin.lock"
    ctx = multiprocessing.get_context("spawn")
    ready, release = ctx.Event(), ctx.Event()
    worker = ctx.Process(target=hold, args=(path, ready, release))
    worker.start()
    try:
        assert ready.wait(10)
        with pytest.raises(TimeoutError), keys._admin_lock(path):
            pytest.fail("second writer entered")
    finally:
        release.set()
        worker.join(10)
    assert worker.exitcode == 0
    with keys._admin_lock(path):
        pass
    path.unlink()


def test_stop_without_database_and_refuse_reenable(registry):
    reg, _, pin = registry
    reg.database.unlink()
    reg.stop()
    with pytest.raises(RegistryError, match="stopped"):
        reg.inspect(require_enabled=True)
    with pytest.raises(RegistryError, match="missing"):
        reg.enable(pin)


def test_unsafe_directory_and_symlink(empty):
    key = public()
    admin = empty.control.parent
    admin.chmod(0o755)
    with pytest.raises(RegistryError, match="Unsafe"):
        empty.provision(key, purpose="dry-run", confirmed=fingerprint(key), operator="admin")
    admin.chmod(0o700)
    (admin / "admin.lock").symlink_to(empty.database)
    with pytest.raises(RegistryError, match="Unsafe"):
        empty.provision(key, purpose="dry-run", confirmed=fingerprint(key), operator="admin")
    assert not empty.database.exists()


def test_interrupted_revocation_cannot_be_reversed(registry, monkeypatch):
    reg, _, old = registry

    def fail(*args):
        raise OSError("before commit")

    with monkeypatch.context() as patch:
        patch.setattr(keys, "_insert", fail)
        with pytest.raises(OSError):
            reg.revoke(old, operator="admin")
    pending = reg.pending()
    assert pending.key_id is None
    with pytest.raises(RegistryError):
        reg.enable(old)
    reg.reconcile(pending)
    assert reg.inspect() == pending
    with pytest.raises(RegistryError):
        reg.enable(pending)


@pytest.mark.skipif(os.name == "posix", reason="POSIX has permission checks")
def test_unsupported_acl_fails_closed(tmp_path):
    with pytest.raises(RegistryError, match="ACL"):
        keys._private(tmp_path, directory=True)


@pytest.mark.parametrize("operation", ["rotate", "revoke"])
def test_first_durable_publish_is_stopped_with_intent(registry, monkeypatch, operation):
    reg, _, old = registry
    new = public()
    publish = keys._publish

    def interrupt(path, state):
        publish(path, state)
        raise OSError("interrupted after first publication")

    with monkeypatch.context() as patch:
        patch.setattr(keys, "_publish", interrupt)
        with pytest.raises(OSError, match="interrupted"):
            if operation == "rotate":
                rotate(reg, old, new)
            else:
                reg.revoke(old, operator="admin")
    reopened = OfflineRegistry(reg.control.parent, reg.database)
    with pytest.raises(RegistryError):
        reopened.enable(old)
    pending = reopened.pending()
    assert pending is not None
    assert pending.key_id == (fingerprint(new) if operation == "rotate" else None)
    reopened.reconcile(pending)
    assert reopened.inspect() == pending
    with pytest.raises(RegistryError):
        reopened.enable(old)


def test_invalid_point_refused_at_enrollment_and_history_read(empty):
    raw = bytes(32)
    key = keys.Ed25519PublicKey.from_public_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    with pytest.raises(RegistryError, match="Ed25519"):
        empty.provision(key, purpose="dry-run", confirmed=digest, operator="admin")
    assert not empty.database.exists()
    first = public()
    old = empty.provision(first, purpose="dry-run", confirmed=fingerprint(first), operator="admin")
    with pytest.raises(RegistryError, match="Ed25519"):
        empty.rotate(old, key, confirmed=digest, operator="admin")
    with closing(sqlite3.connect(empty.database)) as db:
        db.execute("UPDATE key_changes SET public_key=?,new_id=?", (raw, digest))
        db.commit()
    with pytest.raises(RegistryError, match="Ed25519"):
        empty.inspect()


def test_revoke_stops_before_sqlite_write_lock(registry):
    reg, _, old = registry
    with closing(sqlite3.connect(reg.database)) as writer:
        writer.execute("BEGIN IMMEDIATE")
        with pytest.raises(RegistryError) as error:
            reg.revoke(old, operator="incident")
        assert isinstance(error.value.__cause__, sqlite3.OperationalError)
        assert keys._read(writer) == old
        assert not reg._load().enabled
        pending = reg.pending()
        assert pending is not None and pending.key_id is None
        with pytest.raises(RegistryError, match="Cannot enable"):
            reg.enable(old)
    reopened = OfflineRegistry(reg.control.parent, reg.database)
    reopened.reconcile(pending)
    assert reopened.inspect() == pending
    with pytest.raises(RegistryError):
        reopened.enable(old)


def test_revoke_quarantines_mismatched_history(registry):
    reg, _, old = registry
    with closing(sqlite3.connect(reg.database)) as db:
        db.execute("UPDATE key_changes SET operator='changed'")
        db.commit()
    with pytest.raises(RegistryError, match="pin mismatch"):
        reg.revoke(old, operator="incident")
    pending = reg.pending()
    assert pending is not None and pending.key_id is None
    with pytest.raises(RegistryError, match="pin mismatch"):
        reg.reconcile(pending)
    assert not reg._load().enabled and reg.pending() == pending


def test_rotation_keeps_preflight_before_intent(registry):
    reg, key, old = registry
    with pytest.raises(RegistryError, match="previously"):
        rotate(reg, old, key)
    assert reg.pending() is None
    assert reg.inspect(require_enabled=True) == old


def test_unavailable_state_path_cannot_block_revocation(registry):
    reg, _, old = registry
    directory = reg.database.parent
    directory.rename(directory.with_name("detached"))
    directory.symlink_to(directory.with_name("detached"), target_is_directory=True)
    reopened = OfflineRegistry(reg.control.parent, reg.database)
    with pytest.raises(RegistryError, match="missing or unsafe"):
        reopened.revoke(old, operator="incident")
    assert reopened.pending().key_id is None
    assert not reopened._load().enabled


@pytest.mark.parametrize("purpose", [None, "", "mavsdk", "production", "MAVSDK-SIM"])
def test_unknown_purpose_creates_nothing(empty, purpose):
    key = public()
    with pytest.raises(RegistryError):
        empty.provision(key, purpose=purpose, confirmed=fingerprint(key), operator="admin")
    assert not empty.control.exists() and not empty.database.exists()


def test_control_without_purpose_cannot_be_enabled(registry):
    reg, _, pin = registry
    reg.control.write_bytes(reg.control.read_bytes().replace(b'"purpose":"dry-run",', b""))
    with pytest.raises(RegistryError):
        reg.enable(pin)
    with pytest.raises(RegistryError):
        reg.inspect()


@pytest.mark.parametrize("target", ["first", "last", "all"])
def test_purpose_tampering_fails_closed(registry, target):
    reg, _, first = registry
    second = rotate(reg, first, public())
    with closing(sqlite3.connect(reg.database, isolation_level=None)) as db:
        db.execute(
            "UPDATE key_changes SET purpose='mavsdk-sim' WHERE generation=? OR ?='all'",
            (1 if target == "first" else 2, target),
        )
    with pytest.raises(RegistryError):
        reg.enable(second)
    with pytest.raises(RegistryError):
        reg.inspect()
