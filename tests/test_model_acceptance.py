import hashlib
import json
import os
import shutil
import subprocess
import sys
from importlib.metadata import version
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
    assert report["commit"] == harness.clean_revision(harness.ROOT)
    assert report["source_changed"] is False
    for name in ("cryptography", "PyNaCl", "pydantic", "pydantic-core"):
        assert report["dependencies"][name] == version(name)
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


@pytest.mark.parametrize("client", [False, True])
def test_foreign_package_refused(harness, tmp_path, client):
    other = tmp_path / "src"
    shutil.copytree(harness.ROOT / "src/nightjar", other / "nightjar")
    out = tmp_path / "evidence"
    args = ["-m", "scripts.model_acceptance", str(out), "--transport", "direct"]
    if client:
        args = ["-c", harness.CLIENT]
    result = subprocess.run(
        [sys.executable, *args],
        cwd=harness.ROOT,
        check=False,
        env={**os.environ, "PYTHONPATH": str(other)},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0
    assert "loaded outside this checkout" in result.stderr
    assert not out.exists()


@pytest.mark.parametrize("change", ["staged", "unstaged", "untracked"])
def test_dirty_source_refused(harness, tmp_path, change):
    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True)

    git("init", "-q")
    source = tmp_path / "pyproject.toml"
    source.write_text("original")
    git("add", ".")
    git("-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-qm", "base")
    harness.clean_revision(tmp_path)
    if change == "untracked":
        source = tmp_path / "src/new.py"
        source.parent.mkdir()
    source.write_text("changed")
    if change == "staged":
        git("add", ".")
    with pytest.raises(RuntimeError, match="clean source"):
        harness.clean_revision(tmp_path)


def test_revision_change_prevents_manifest(harness, tmp_path, monkeypatch):
    out = tmp_path / "changed"
    revisions = iter(["a" * 40, "b" * 40])
    monkeypatch.setattr(harness, "clean_revision", lambda root: next(revisions))
    with pytest.raises(RuntimeError, match="revision changed"):
        harness.collect(out, "direct")
    assert not (out / "manifest.json").exists()
