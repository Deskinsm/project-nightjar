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


def test_network_requires_only_active_loopback(probe, tmp_path):
    assert not probe.loopback_only(tmp_path)
    lo = tmp_path / "lo"
    lo.mkdir()
    flags = lo / "flags"
    flags.write_text("0x8")
    assert not probe.loopback_only(tmp_path)
    flags.write_text("0x9")
    assert probe.loopback_only(tmp_path)
    (tmp_path / "eth0").mkdir()
    assert not probe.loopback_only(tmp_path)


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


def test_storage_cleanup(probe, tmp_path, monkeypatch):
    import tempfile

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    assert probe.local_storage()
    assert not list(tmp_path.iterdir())


def test_diagnostic(probe, binary, monkeypatch, capsys):
    path, digest = binary
    args = ["--revision", "1" * 40, "--px4-binary", str(path), "--px4-sha256", digest]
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
    path.unlink()
    assert probe.main(args) == 1
    assert "FAIL  Executable" in capsys.readouterr().out
    monkeypatch.setattr(sys, "platform", "win32")
    assert probe.main(args) == 1
    assert "Linux required" in capsys.readouterr().out
