import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux lab diagnostics")


@pytest.fixture
def probe(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1]))
    from scripts import simulation_readiness

    return simulation_readiness


@pytest.fixture
def binary(tmp_path):
    path = tmp_path / "fake"
    path.write_text(f"#!/bin/sh\ntouch '{tmp_path}/ran'\n")
    path.chmod(0o700)
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def test_binary_read_only(probe, binary, tmp_path, monkeypatch):
    path, digest = binary
    assert probe.binary_matches(path, digest)
    assert not (tmp_path / "ran").exists()
    assert not probe.binary_matches(path, "0" * 64)
    assert not probe.binary_matches(path, "")
    monkeypatch.setattr(probe, "MAX_BYTES", 1)
    assert not probe.binary_matches(path, digest)


def test_nonfiles_and_permissions(probe, binary, tmp_path):
    path, digest = binary
    link = tmp_path / "link"
    link.symlink_to(path)
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    path.chmod(0o600)
    for candidate in [path, link, fifo, tmp_path]:
        assert not probe.binary_matches(candidate, digest)


def test_foreign_sysfs_cannot_hide_interface(probe, monkeypatch, tmp_path):
    (tmp_path / "lo").mkdir()
    (tmp_path / "lo/flags").write_text("0x9")
    monkeypatch.setattr(Path, "iterdir", lambda self: iter([tmp_path / "lo"]))
    monkeypatch.setattr(Path, "read_text", lambda self: "0x9")
    monkeypatch.setattr(probe.socket, "if_nameindex", lambda: [(1, "lo"), (2, "eth0")])
    assert not probe.loopback_only()


@pytest.mark.parametrize("flags,expected", [(8, False), (1, False), (9, True)])
def test_network_requires_active_real_loopback(probe, monkeypatch, flags, expected):
    monkeypatch.setattr(probe.socket, "if_nameindex", lambda: [(1, "lo")])
    monkeypatch.setattr(probe, "loopback_flags", lambda: flags)
    assert probe.loopback_only() is expected


def test_interface_change(probe, monkeypatch):
    snapshots = iter([[(1, "lo")], [(1, "lo"), (2, "eth0")]])
    monkeypatch.setattr(probe.socket, "if_nameindex", lambda: next(snapshots))
    monkeypatch.setattr(probe, "loopback_flags", lambda: 9)
    assert not probe.loopback_only()


def test_live_linux_probes(probe, monkeypatch, tmp_path):
    from nightjar import supervised_run

    monkeypatch.setattr(supervised_run, "_endpoint", lambda: tmp_path / "dry-run.sock")
    try:
        flags = probe.loopback_flags()
        assert flags & 8
        assert probe.local_socket()
    except PermissionError:
        pytest.skip("Sandbox prohibits kernel socket probes")
    calls = []

    def second_peer_wrong(conn):
        calls.append(conn)
        return len(calls) == 1

    monkeypatch.setattr(supervised_run, "_same_account", second_peer_wrong)
    assert not probe.local_socket()
    assert len(calls) == 2
    assert not list(tmp_path.iterdir())


def test_checkout(probe, tmp_path, monkeypatch):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path).decode().strip()

    git("init", "-q")
    git(
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.org",
        "commit",
        "--allow-empty",
        "-m",
        "test",
    )
    monkeypatch.setattr(probe, "ROOT", tmp_path)
    head = git("rev-parse", "HEAD")
    assert probe.checkout_matches(head)
    assert not probe.checkout_matches("0" * 40)
    (tmp_path / "stray").touch()
    assert not probe.checkout_matches(head)


def test_dependencies(probe, monkeypatch):
    assert probe.dependencies_match()
    monkeypatch.setattr(probe.metadata, "version", lambda name: "0.0.1")
    assert not probe.dependencies_match()


@pytest.fixture
def lab(tmp_path, monkeypatch):
    from nightjar import audit, supervised_run

    admin, state, endpoint, audit_dir = [
        tmp_path / name for name in ("admin", "state", "socket", "audit")
    ]
    for directory in (admin, state, endpoint, audit_dir):
        directory.mkdir(mode=0o700)
    monkeypatch.setattr(supervised_run, "_endpoint", lambda: endpoint / "dry-run.sock")
    monkeypatch.setattr(audit, "default_audit_directory", lambda: audit_dir)
    return admin, state, endpoint, audit_dir


def test_storage_cleanup(probe, lab):
    admin, state, _, audit_dir = lab
    assert probe.registry_storage(admin, state)
    assert probe.audit_storage()
    assert all(not list(directory.iterdir()) for directory in lab)
    assert not probe.registry_storage(admin, admin)
    state.chmod(0o755)
    assert not probe.registry_storage(admin, state)
    audit_dir.rmdir()
    with pytest.raises(FileNotFoundError):
        probe.audit_storage()


def test_diagnostic(probe, binary, monkeypatch, capsys, lab):
    path, digest = binary
    args = ["--revision", "1" * 40, "--px4-binary", str(path), "--px4-sha256", digest]
    args.extend(["--admin-dir", str(lab[0]), "--state-dir", str(lab[1])])
    monkeypatch.setattr(sys, "base_prefix", "test-base")
    monkeypatch.setattr(probe, "checkout_matches", lambda rev, observed: True)
    monkeypatch.setattr(probe, "loopback_only", lambda observed: True)
    calls = []

    def denied(family, kind):
        calls.append((family, kind))
        raise PermissionError("sensitive detail")

    monkeypatch.setattr(probe.socket, "socket", denied)
    assert probe.main(args) == 1
    assert calls == [(probe.socket.AF_UNIX, probe.socket.SOCK_STREAM)]
    output = capsys.readouterr().out
    assert "FAIL  Private Unix socket" in output and "sensitive" not in output
    assert "PASS  Executable" in output
    monkeypatch.setattr(probe, "local_socket", lambda: True)
    assert probe.main(args) == 0
    assert "Manual isolation review and PX4 acceptance still required" in capsys.readouterr().out
    assert digest in output and "host isolation unverified" in output

    def unavailable(observed):
        raise PermissionError

    monkeypatch.setattr(probe, "loopback_only", unavailable)
    assert probe.main(args) == 1
    assert "FAIL  Active loopback" in capsys.readouterr().out
    monkeypatch.setattr(probe, "loopback_only", lambda observed: True)
    path.unlink()
    assert probe.main(args) == 1
    assert "FAIL  Executable" in capsys.readouterr().out
    monkeypatch.setattr(sys, "platform", "win32")
    assert probe.main(args) == 1
    assert "Linux required" in capsys.readouterr().out


@pytest.fixture
def rehearsal(probe, binary, lab, monkeypatch, tmp_path):
    from scripts import verify_evidence

    path, digest = binary
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=probe.ROOT, text=True).strip()
    root = tmp_path / "record"
    monkeypatch.setattr(sys, "base_prefix", "test-base")
    monkeypatch.setattr(probe.socket, "if_nameindex", lambda: [(1, "lo")])
    monkeypatch.setattr(probe, "loopback_flags", lambda: 9)
    monkeypatch.setattr(probe, "local_socket", lambda: True)
    args = [
        "--revision",
        head,
        "--px4-binary",
        str(path),
        "--px4-sha256",
        digest,
        "--admin-dir",
        str(lab[0]),
        "--state-dir",
        str(lab[1]),
        "--evidence-dir",
        str(root),
    ]
    report = root / "readiness.json"

    def verify(trusted=None, revision=head, px4=digest):
        return verify_evidence.main(
            [
                "readiness",
                str(root),
                "--commit",
                revision,
                "--sha256",
                trusted or hashlib.sha256(report.read_bytes()).hexdigest(),
                "--px4-sha256",
                px4,
            ]
        )

    return args, report, verify


def test_rehearsal_record(probe, rehearsal, tmp_path, capsys):
    args, report, verify = rehearsal
    assert probe.main(args) == 0
    raw = report.read_bytes()
    trusted = hashlib.sha256(raw).hexdigest()
    assert trusted in capsys.readouterr().out
    assert os.fsencode(tmp_path) not in raw and os.fsencode(probe.ROOT) not in raw
    assert b"src/nightjar/__init__.py" in raw
    assert report.parent.stat().st_mode & 0o077 == 0
    assert verify(trusted) == 0
    assert verify(revision="0" * 40) == 1
    assert verify(px4="0" * 64) == 1
    assert probe.main(args) == 1
    assert report.read_bytes() == raw
    report.write_bytes(raw + b" ")
    assert verify(trusted) == 1


def test_failed_rehearsal(probe, rehearsal, monkeypatch, capsys):
    args, report, verify = rehearsal
    monkeypatch.setattr(probe.socket, "if_nameindex", lambda: [(1, "lo"), (2, "eth0")])
    assert probe.main(args) == 1
    assert b"eth0" in report.read_bytes()
    assert verify() == 4
    assert "FAILED prerequisites" in capsys.readouterr().out


@pytest.mark.parametrize(
    "key,value",
    [
        ("head", "0" * 40),
        ("origin", "/private/wrong"),
        ("binary_sha256", "f" * 64),
        ("flags", 1),
        ("interfaces", ["eth0"]),
        ("packages", {}),
        ("python", "3.9.0"),
    ],
)
def test_inconsistent_observations(probe, rehearsal, key, value):
    args, report, verify = rehearsal
    assert probe.main(args) == 0
    record = json.loads(report.read_bytes())
    record["observed"][key] = value
    report.write_text(json.dumps(record))
    assert verify() == 1


@pytest.mark.parametrize("change", ["missing", "boolean", "failed", "extra", "duplicate"])
def test_inconsistent_checks(probe, rehearsal, change):
    args, report, verify = rehearsal
    assert probe.main(args) == 0
    record = json.loads(report.read_bytes())
    if change == "missing":
        del record["checks"]["peer"]
    elif change == "boolean":
        record["checks"]["peer"] = 1
    elif change == "failed":
        record["checks"]["peer"] = False
    elif change == "extra":
        record["release_approved"] = True
    raw = json.dumps(record)
    if change == "duplicate":
        raw = '{"exit_code":0,' + raw[1:]
    report.write_text(raw)
    assert verify() == 1


def test_interrupted_publication(probe, rehearsal, monkeypatch):
    args, report, verify = rehearsal

    def fail(*args):
        raise OSError

    monkeypatch.setattr(Path, "rename", fail)
    assert probe.main(args) == 1
    assert not report.exists()
    assert verify(trusted="0" * 64) == 1


def test_private_report_with_permissive_umask(probe, rehearsal):
    args, report, _ = rehearsal
    previous = os.umask(0)
    try:
        assert probe.main(args) == 0
    finally:
        os.umask(previous)
    assert report.stat().st_mode & 0o777 == 0o600
    assert report.parent.stat().st_mode & 0o777 == 0o700


def test_no_digest_when_directory_sync_fails(probe, rehearsal, monkeypatch, capsys):
    args, report, _ = rehearsal
    sync = probe.sync_directory

    def fail_after_rename(directory):
        if directory == report.parent:
            assert report.is_file()
            raise OSError
        sync(directory)

    monkeypatch.setattr(probe, "sync_directory", fail_after_rename)
    assert probe.main(args) == 1
    output = capsys.readouterr()
    assert "Report SHA-256" not in output.out
    assert "publication unconfirmed" in output.err


@pytest.mark.parametrize("case", ["exists", "admin", "audit", "socket", "checkout"])
def test_bad_destination_before_probes(probe, rehearsal, lab, case, monkeypatch):
    args, report, _ = rehearsal
    admin, _, endpoint, audit = lab
    if case == "exists":
        report.parent.mkdir()
    else:
        target = {
            "admin": admin,
            "audit": audit,
            "socket": endpoint,
            "checkout": probe.ROOT / "unused",
        }[case]
        if case != "checkout":
            target.rmdir()
        args[-1] = str(target)
    monkeypatch.setattr(probe, "checkout_matches", lambda *_: pytest.fail("probes ran"))
    assert probe.main(args) == 1
    if case != "exists":
        assert not Path(args[-1]).exists()


def test_nonprintable_interfaces(probe, rehearsal, monkeypatch):
    args, report, verify = rehearsal
    monkeypatch.setattr(probe.socket, "if_nameindex", lambda: [(1, "lo"), (2, "eth\x1b")])
    assert probe.main(args) == 1
    record = json.loads(report.read_bytes())
    assert record["observed"]["interfaces"] == ["lo", "<redacted>"]
    assert verify() == 4
    record["observed"]["interfaces"][1] = "eth\x1b"
    report.write_text(json.dumps(record))
    assert verify() == 1


def test_replacement_rejected_against_original_pin(probe, rehearsal, monkeypatch):
    args, report, verify = rehearsal
    monkeypatch.setattr(probe, "local_socket", lambda: False)
    assert probe.main(args) == 1
    trusted = hashlib.sha256(report.read_bytes()).hexdigest()
    assert verify(trusted) == 4
    record = json.loads(report.read_bytes())
    record["checks"]["peer"] = True
    record["exit_code"] = 0
    report.write_text(json.dumps(record))
    assert verify(trusted) == 1
