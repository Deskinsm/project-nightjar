import hashlib
import json
import os
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX registry")


@pytest.fixture
def rehearsal(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1]))
    from scripts import migration_rehearsal

    return migration_rehearsal


def test_rehearsal(rehearsal, tmp_path):
    out = tmp_path / "rehearsal"
    result = rehearsal.collect(out)
    raw = (out / "report.json").read_text()
    assert result == json.loads(raw)
    assert str(tmp_path) not in raw and "PRIVATE KEY" not in raw and "nonce" not in raw
    assert {p.name for p in out.iterdir()} == {"private", "report.json"}
    assert out.stat().st_mode & 0o077 == 0
    assert result["source_commit"] == rehearsal.LEGACY
    assert result["destination_commit"] == rehearsal.clean_revision(rehearsal.ROOT)
    assert result["old_stop"] == {"closed": True, "durable": True, "enabled": False}
    archive = out / "private"
    control = json.loads((archive / "admin/control.json").read_bytes())
    assert control["enabled"] is False and control["pending"] is None
    assert control["current"] == result["old_pin"]
    assert "purpose" not in result["old_pin"]
    assert result["new_pin"]["purpose"] == "mavsdk-sim"
    for field in ("installation_id", "key_id"):
        assert result["old_pin"][field] != result["new_pin"][field]
    assert result["host_enable"] == {"dry-run": False, "mavsdk-sim": True}
    assert result["missing_purpose_error"] == "Invalid or pre-purpose control file"
    assert result["handoffs"] == 0 and result["new_signature_checked"] is True
    assert set(result["archive_sha256"]) == {
        "admin/control.json",
        "admin/admin.lock",
        "state/registry.db",
    }
    for name, expected in result["archive_sha256"].items():
        assert hashlib.sha256((archive / name).read_bytes()).hexdigest() == expected
    with pytest.raises(FileExistsError):
        rehearsal.collect(out)
    assert (out / "report.json").read_text() == raw


@pytest.mark.parametrize("case", ["legacy", "stop", "archive", "purpose", "wrong-host", "identity"])
def test_failure_withholds_report(rehearsal, tmp_path, monkeypatch, case):
    out = tmp_path / "failed"
    if case == "legacy":
        monkeypatch.setattr(rehearsal, "SOURCE_SHA256", "0" * 64)
        error = "legacy package"
    elif case == "stop":
        original = rehearsal.run_legacy

        def active(archive, work):
            result = original(archive, work)
            path = archive / "admin/control.json"
            control = json.loads(path.read_bytes())
            control["enabled"] = True
            path.write_text(json.dumps(control))
            return result

        monkeypatch.setattr(rehearsal, "run_legacy", active)
        error = "Legacy control"
    elif case == "archive":
        original = rehearsal.check_old

        def corrupt(old, pin):
            refusal = original(old, pin)
            old.database.write_bytes(b"damaged")
            return refusal

        monkeypatch.setattr(rehearsal, "check_old", corrupt)
        error = "Archived state changed"
    elif case == "purpose":
        monkeypatch.setattr(rehearsal.OfflineRegistry, "inspect", lambda self: None)
        error = "Unbound installation accepted"
    elif case == "wrong-host":
        monkeypatch.setattr(rehearsal.DryRunHost, "enable", lambda *args: True)
        error = "Unexpected host decision"
    else:
        original = rehearsal.check_new

        def reuse(new, previous):
            provision = new.provision

            def duplicate(*args, **kwargs):
                pin = provision(*args, **kwargs)
                previous["installation_id"] = str(pin.installation_id)
                return pin

            monkeypatch.setattr(new, "provision", duplicate)
            return original(new, previous)

        monkeypatch.setattr(rehearsal, "check_new", reuse)
        error = "Fresh identity mismatch"
    with pytest.raises(RuntimeError, match=error):
        rehearsal.collect(out)
    assert not (out / "report.json").exists()


@pytest.mark.parametrize("field", ["closed", "durable", "enabled"])
def test_invalid_legacy_observation_blocks_report(rehearsal, tmp_path, monkeypatch, field):
    original = rehearsal.run_legacy

    def changed(archive, work):
        result = original(archive, work)
        result[field] = not result[field]
        return result

    monkeypatch.setattr(rehearsal, "run_legacy", changed)
    out = tmp_path / "failed"
    with pytest.raises(RuntimeError, match="Legacy stop unconfirmed"):
        rehearsal.collect(out)
    assert not (out / "report.json").exists()


@pytest.mark.parametrize("change", ["extra", "directory", "sidecar", "missing", "lock", "link"])
def test_archive_changes_block_report(rehearsal, tmp_path, monkeypatch, change):
    original = rehearsal.check_old

    def mutate(old, pin):
        refusal = original(old, pin)
        admin = old.control.parent
        lock = admin / "admin.lock"
        if change == "extra":
            (admin / "unexpected").touch()
        elif change == "directory":
            (admin.parent / "extra").mkdir()
        elif change == "sidecar":
            old.database.with_suffix(".db-wal").touch()
        elif change == "missing":
            lock.unlink()
        elif change == "lock":
            lock.write_bytes(b"changed")
        else:
            lock.unlink()
            lock.symlink_to(tmp_path / "empty")
        return refusal

    (tmp_path / "empty").touch()
    monkeypatch.setattr(rehearsal, "check_old", mutate)
    out = tmp_path / "failed"
    with pytest.raises(RuntimeError, match="archive layout|archive file|Archived state changed"):
        rehearsal.collect(out)
    assert not (out / "report.json").exists()
