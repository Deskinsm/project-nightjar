import hashlib
import json
import os
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from nightjar.audit_chain import encode_record

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX evidence")


@pytest.fixture(scope="module")
def tools():
    with pytest.MonkeyPatch.context() as mp:
        mp.syspath_prepend(str(Path(__file__).resolve().parents[1]))
        from scripts import migration_rehearsal, model_acceptance, verify_evidence

        yield verify_evidence, model_acceptance, migration_rehearsal


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(tools, root, kind, *, commit=None, trusted=None):
    index = root / ("manifest.json" if kind in ("direct", "socket") else "report.json")
    revision = commit or tools[1].clean_revision(tools[1].ROOT)
    return tools[0].main([kind, str(root), "--commit", revision, "--sha256", trusted or sha(index)])


@pytest.fixture(scope="module")
def original(tools, tmp_path_factory):
    root = tmp_path_factory.mktemp("source") / "model"
    tools[1].collect(root, "direct")
    return root


@pytest.fixture
def model(original, tmp_path):
    return shutil.copytree(original, tmp_path / "review")


def test_read_only_and_independent_inputs(tools, model):
    before = {p: (sha(p), p.stat().st_mtime_ns) for p in model.rglob("*") if p.is_file()}
    assert run(tools, model, "direct") == 0
    assert run(tools, model, "direct", commit="a" * 40) == 1
    assert run(tools, model, "direct", trusted="0" * 64) == 1
    assert run(tools, model, "socket") == 1
    assert before == {p: (sha(p), p.stat().st_mtime_ns) for p in model.rglob("*") if p.is_file()}


def test_socket(tools, tmp_path):
    root = tmp_path / "socket"
    tools[1].collect(root, "socket")
    assert run(tools, root, "socket") == 0


@pytest.mark.parametrize(
    "change",
    [
        "missing",
        "duplicate",
        "extra",
        "dirty",
        "exit",
        "delay",
        "head",
        "count",
        "key",
        "signature",
        "replay",
        "nonce",
        "chain",
        "outcome",
        "refusal",
        "digest",
        "bool",
        "path",
    ],
)
def test_rehashed_fabrication(tools, model, change):
    # Give the verifier the digest of the *edited* index to exercise deeper checks.
    index = model / "manifest.json"
    report = json.loads(index.read_bytes())
    cases = report["scenarios"]
    if change == "missing":
        cases.pop()
    elif change == "duplicate":
        cases[2] = cases[0]
    elif change == "extra":
        report["secret"] = "unexpected"
    elif change == "dirty":
        report["source_changed"] = True
    elif change == "exit":
        cases[3]["exit_code"] = 0
    elif change == "delay":
        cases[4]["stop_seconds"] = 2
    elif change in ("head", "count"):
        log = next(iter(cases[0]["logs"].values()))
        if change == "head":
            log["head"] = "f" * 64
        else:
            log["records"] -= 1
    elif change == "key":
        report["revoked_pin"]["key_id"] = report["pin"]["key_id"]
    elif change == "bool":
        cases[0]["exit_code"] = False
    elif change == "path":
        report["sha256"]["../../outside"] = "0" * 64
    elif change == "digest":
        report["sha256"]["success/mission.json"] = "0" * 64
    elif change in ("signature", "replay", "nonce"):
        file = model / "replay/signed.json"
        if change == "signature":
            data = json.loads(file.read_bytes())
            data["signature_b64"] = "AAAA"
            file = model / "revoked/signed.json"
            file.write_text(json.dumps(data))
        elif change == "replay":
            file.write_bytes((model / "recovery/signed.json").read_bytes())
        else:
            (model / "revoked/signed.json").write_bytes(file.read_bytes())
            file = model / "revoked/signed.json"
        report["sha256"][file.relative_to(model).as_posix()] = sha(file)
    else:
        case = cases[1 if change == "refusal" else 3]
        name = next(iter(case["logs"]))
        file = model / case["name"] / name
        lines = file.read_bytes().splitlines(keepends=True)
        last = json.loads(lines[-1])
        if change == "refusal":
            last["details"]["reason_code"] = "admission_closed"
        else:
            last["details"]["recovery_status"] = "failed"
        if change == "chain":
            lines[-1] = lines[-1].replace(b"landing_confirmed", b"failed")
        else:
            body = {k: last[k] for k in ("timestamp_utc", "event", "details", "mission_id")}
            lines[-1] = encode_record(body, last["previous_sha256"])
        file.write_bytes(b"".join(lines))
        case["logs"][name]["head"] = hashlib.sha256(lines[-1]).hexdigest()
        report["sha256"][file.relative_to(model).as_posix()] = sha(file)
    index.write_text(json.dumps(report))
    assert run(tools, model, "direct") == 1


@pytest.mark.parametrize(
    "change",
    ["link", "hardlink", "fifo", "symlink-dir", "extra", "missing", "oversize", "duplicate-key"],
)
def test_unsafe_bundle(tools, model, tmp_path, change, capsys):
    path = model / "success/mission.json"
    if change in ("link", "hardlink", "fifo"):
        outside = path.rename(tmp_path / "sensitive")
        if change == "link":
            path.symlink_to(outside)
        elif change == "hardlink":
            os.link(outside, path)
        else:
            os.mkfifo(path)
    elif change == "symlink-dir":
        outside = path.parent.rename(tmp_path / "sensitive")
        path.parent.symlink_to(outside)
    elif change == "extra":
        (model / "sensitive").touch()
    elif change == "missing":
        path.unlink()
    elif change == "oversize":
        path.write_bytes(b"X" * 65537)
    else:
        index = model / "manifest.json"
        index.write_bytes(b'{"source_changed":false,' + index.read_bytes()[1:])
    assert run(tools, model, "direct") == 1
    assert "sensitive" not in capsys.readouterr().err


def test_migration_modes(tools, tmp_path, capsys):
    root = tmp_path / "full"
    tools[2].collect(root)
    assert run(tools, root, "migration") == 0
    assert run(tools, root, "report-only") == 1
    public = tmp_path / "public"
    public.mkdir()
    shutil.copy(root / "report.json", public)
    assert run(tools, public, "report-only") == 3
    assert "archive NOT checked" in capsys.readouterr().out
    assert run(tools, public, "migration") == 1
    (root / "private/admin/admin.lock").write_bytes(b"changed")
    assert run(tools, root, "migration") == 1
    index = public / "report.json"
    report = json.loads(index.read_bytes())
    report["old_stop"]["durable"] = False
    index.write_text(json.dumps(report))
    assert run(tools, public, "report-only") == 1


@pytest.mark.parametrize("change", ["enabled", "wrong-pin", "extra", "handoff", "identity", "host"])
def test_migration_contradictions(tools, tmp_path, change):
    root = tmp_path / "migration"
    report = tools[2].collect(root)
    if change in ("enabled", "wrong-pin"):
        control = root / "private/admin/control.json"
        data = json.loads(control.read_bytes())
        if change == "enabled":
            data["enabled"] = True
        else:
            data["current"]["key_id"] = report["new_pin"]["key_id"]
        control.write_text(json.dumps(data))
        report["archive_sha256"]["admin/control.json"] = sha(control)
    elif change == "extra":
        (root / "private/state/registry.db-wal").touch()
    elif change == "handoff":
        report["handoffs"] = 1
    elif change == "identity":
        report["new_pin"]["installation_id"] = report["old_pin"]["installation_id"]
    elif change == "host":
        report["host_enable"]["dry-run"] = True
    (root / "report.json").write_text(json.dumps(report))
    assert run(tools, root, "migration") == 1


@pytest.mark.parametrize(
    "change", ["history", "installation", "key", "row", "extra", "view", "bad-db"]
)
def test_migration_requires_archived_enrollment(tools, tmp_path, change):
    root = tmp_path / "rehearsal"
    report = tools[2].collect(root)
    db = root / "private/state/registry.db"
    control = root / "private/admin/control.json"
    if change in ("history", "installation", "key"):
        field = {"history": "history_sha256", "installation": "installation_id", "key": "key_id"}[
            change
        ]
        pin = report["old_pin"]
        pin[field] = (
            "00000000-0000-4000-8000-000000000001" if change == "installation" else "0" * 64
        )
        data = json.loads(control.read_bytes())
        data["current"] = pin
        control.write_text(json.dumps(data))
    elif change == "bad-db":
        db.write_bytes(db.read_bytes()[:128])
    else:
        with closing(sqlite3.connect(db)) as conn:
            if change == "row":
                conn.execute("UPDATE key_changes SET operator='another'")
            elif change == "extra":
                conn.execute(
                    "INSERT INTO key_changes SELECT 2, installation, 'revoke', new_id, "
                    "NULL, NULL, operator, changed_utc FROM key_changes"
                )
            else:
                conn.execute("ALTER TABLE key_changes RENAME TO saved")
                conn.execute("CREATE VIEW key_changes AS SELECT * FROM saved")
            conn.commit()
    report["archive_sha256"]["admin/control.json"] = sha(control)
    report["archive_sha256"]["state/registry.db"] = sha(db)
    (root / "report.json").write_text(json.dumps(report))
    assert run(tools, root, "migration") == 1


@pytest.mark.parametrize("backward", [True, False])
def test_log_time_order_after_rechaining(tools, model, backward):
    index = model / "manifest.json"
    report = json.loads(index.read_bytes())
    case = report["scenarios"][0]
    name = next(iter(case["logs"]))
    file = model / "success" / name
    lines = file.read_bytes().splitlines(keepends=True)
    record = json.loads(lines[-1])
    body = {k: record[k] for k in ("event", "details", "mission_id")}
    body["timestamp_utc"] = (
        "2000-01-01T00:00:00+00:00" if backward else json.loads(lines[-2])["timestamp_utc"]
    )
    lines[-1] = encode_record(body, record["previous_sha256"])
    file.write_bytes(b"".join(lines))
    case["logs"][name]["head"] = hashlib.sha256(lines[-1]).hexdigest()
    report["sha256"]["success/" + name] = sha(file)
    index.write_text(json.dumps(report))
    assert run(tools, model, "direct") == (1 if backward else 0)
