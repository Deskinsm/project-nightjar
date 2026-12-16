import hashlib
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
    monkeypatch.setattr(probe, "checkout_matches", lambda rev: True)
    monkeypatch.setattr(probe, "loopback_only", lambda: True)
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

    def unavailable():
        raise PermissionError

    monkeypatch.setattr(probe, "loopback_only", unavailable)
    assert probe.main(args) == 1
    assert "FAIL  Active loopback" in capsys.readouterr().out
    monkeypatch.setattr(probe, "loopback_only", lambda: True)
    path.unlink()
    assert probe.main(args) == 1
    assert "FAIL  Executable" in capsys.readouterr().out
    monkeypatch.setattr(sys, "platform", "win32")
    assert probe.main(args) == 1
    assert "Linux required" in capsys.readouterr().out
