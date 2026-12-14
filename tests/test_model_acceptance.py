import hashlib
import json
import os
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX registry")


@pytest.fixture
def harness(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1]))
    from scripts import model_acceptance

    return model_acceptance


@pytest.mark.parametrize("transport", ["direct", "socket"])
def test_model_evidence(harness, tmp_path, transport):
    out = tmp_path / "evidence"
    report = harness.collect(out, transport)
    assert report == json.loads((out / "manifest.json").read_text())
    assert report["transport"] == transport
    assert report["revoked_pin"]["key_id"] is None
    assert [x["exit_code"] for x in report["scenarios"]] == [0, 4, 4, 5, 4, 4]
    assert report["scenarios"][4]["stop_seconds"] < 2
    assert (out / "success/signed.json").read_bytes() == (out / "replay/signed.json").read_bytes()
    assert not list(out.rglob("*.db"))
    for path, expected in report["sha256"].items():
        data = (out / path).read_bytes()
        assert b"PRIVATE KEY" not in data
        assert hashlib.sha256(data).hexdigest() == expected
    with pytest.raises(FileExistsError):
        harness.collect(out, transport)


def test_damage_prevents_manifest(harness, tmp_path, monkeypatch):
    out = tmp_path / "broken"
    inspect = harness.inspect_log

    def damage(path):
        path.write_bytes(path.read_bytes()[:-1])
        return inspect(path)

    monkeypatch.setattr(harness, "inspect_log", damage)
    with pytest.raises(ValueError, match="malformed"):
        harness.collect(out, "direct")
    assert not (out / "manifest.json").exists()
