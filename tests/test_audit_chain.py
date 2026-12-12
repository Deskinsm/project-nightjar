import hashlib
import io
import json
import sys
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from nightjar.audit import Rejection, write_audit_record, write_rejection_best_effort
from nightjar.audit_chain import GENESIS, encode_record, verify_audit
from nightjar.cli import load_mission, main


@pytest.fixture
def log(tmp_path):
    mission = uuid4()
    for i in range(3):
        path = write_audit_record(
            mission_id=mission,
            event="step",
            details={"index": i, "text": "雪"},
            log_directory=tmp_path,
        )
    return path


def test_links_and_checkpoint_allow_growth(log):
    rows = log.read_bytes().splitlines(keepends=True)
    assert json.loads(rows[0])["previous_sha256"] == GENESIS
    digest = hashlib.sha256(rows[0]).hexdigest()
    assert json.loads(rows[1])["previous_sha256"] == digest
    with log.open("rb") as source:
        result = verify_audit(source, digest)
    assert result.records == 3 and result.checkpoint_line == 1
    assert result.head == hashlib.sha256(rows[-1]).hexdigest()


@pytest.mark.parametrize(
    "mutation,first_bad",
    [
        ("edit", 2),
        ("last", 3),
        ("delete", 2),
        ("reorder", 1),
        ("repeat", 2),
        ("partial", 3),
        ("duplicate_key", 1),
        ("legacy", 1),
        ("blank", 2),
        ("encoding", 2),
        ("version", 1),
        ("newline", 3),
    ],
)
def test_reports_first_bad_line(log, mutation, first_bad):
    rows = log.read_bytes().splitlines(keepends=True)
    if mutation == "edit":
        rows[1] = rows[1].replace(b'"index": 1', b'"index": 9')
    elif mutation == "last":
        rows[-1] = rows[-1].replace(b"step", b"stop")
    elif mutation == "delete":
        del rows[1]
    elif mutation == "reorder":
        rows[0], rows[1] = rows[1], rows[0]
    elif mutation == "repeat":
        rows.insert(1, rows[0])
    elif mutation == "partial":
        rows[-1] = rows[-1][:30]
    elif mutation == "duplicate_key":
        rows[0] = b'{"event": "other", ' + rows[0][1:]
    elif mutation == "legacy":
        rows[0] = b'{"event": "step"}\n'
    elif mutation == "blank":
        rows.insert(1, b"\n")
    elif mutation == "encoding":
        rows[1] = b"\xff\n"
    elif mutation == "version":
        rows[0] = rows[0].replace(b"audit-v1", b"audit-v2")
    elif mutation == "newline":
        rows[-1] = rows[-1].rstrip(b"\n")
    with pytest.raises(ValueError, match=f"line {first_bad} "):
        verify_audit(io.BytesIO(b"".join(rows)))


@pytest.mark.parametrize("attack", ["truncate", "rewrite"])
def test_checkpoint_detects_otherwise_consistent_changes(log, attack):
    data = log.read_bytes()
    checkpoint = verify_audit(io.BytesIO(data)).head
    rows = data.splitlines(keepends=True)
    if attack == "truncate":
        rows.pop()
    else:
        link = GENESIS
        for i, row in enumerate(rows):
            body = json.loads(row)
            for name in ("chain_version", "record_sha256", "previous_sha256"):
                del body[name]
            if i == 0:
                body["details"]["index"] = 100
            rows[i] = encode_record(body, link)
            link = hashlib.sha256(rows[i]).hexdigest()
    altered = b"".join(rows)
    assert verify_audit(io.BytesIO(altered)).records == len(rows)
    with pytest.raises(ValueError, match="checkpoint"):
        verify_audit(io.BytesIO(altered), checkpoint)


def test_shared_ledger_accepts_multiple_missions_and_missing_id(ledger):
    missions = [
        None,
        load_mission(Path("missions/example_mission.json")),
        load_mission(Path("missions/rejected_mission.json")),
    ]
    for i, reason in enumerate(Rejection):
        write_rejection_best_effort(
            mission=missions[i % len(missions)], command="validate", executor=None, reason=reason
        )
    with ledger.open("rb") as source:
        assert verify_audit(source).records == len(Rejection)


def test_mixed_mission_even_with_recomputed_hash(log):
    data = log.read_bytes()
    head = verify_audit(io.BytesIO(data)).head
    extra = encode_record(
        {"mission_id": str(uuid4()), "timestamp_utc": "t", "event": "step", "details": {}}, head
    )
    with pytest.raises(ValueError, match="line 4"):
        verify_audit(io.BytesIO(data + extra))


def test_cli_read_only(log, monkeypatch, capsys, ledger):
    data = log.read_bytes()
    args = ["nightjar", "audit", "verify", str(log)]
    monkeypatch.setattr(sys, "argv", args)
    assert main() == 0
    assert "No trusted checkpoint" in capsys.readouterr().out
    args.extend(["--checkpoint", verify_audit(io.BytesIO(data)).head])
    assert main() == 0
    assert "through line 3" in capsys.readouterr().out
    args[-1] = "0" * 64
    assert main() == 1
    assert log.read_bytes() == data
    log.write_bytes(b"")
    assert main() == 1
    log.unlink()
    assert main() == 2
    assert not ledger.exists()
    assert not log.exists()


def test_oversized_tail_fails_without_modifying_log(tmp_path):
    from nightjar.audit_chain import MAX_LINE

    mission = uuid4()
    path = tmp_path / f"{mission}.jsonl"
    data = b"a" * (MAX_LINE + 1)
    path.write_bytes(data)
    with pytest.raises(ValueError, match="too large"):
        write_audit_record(mission_id=mission, event="step", details={}, log_directory=tmp_path)
    assert path.read_bytes() == data
    with pytest.raises(ValueError, match="line 1"):
        verify_audit(io.BytesIO(data))


def test_dry_run_log_verifies(tmp_path):
    from nightjar.executor import DryRunExecutor

    mission = load_mission(Path("missions/example_mission.json"))
    result = DryRunExecutor(log_directory=tmp_path).execute(mission)
    with result.log_path.open("rb") as source:
        assert verify_audit(source).records == len(mission.actions) + 2


def test_checkpoint_only_anchors_prefix(log):
    first, middle, last = log.read_bytes().splitlines(keepends=True)
    checkpoint = hashlib.sha256(middle).hexdigest()
    changed = last.replace(b'"index": 2', b'"index": 8')
    with pytest.raises(ValueError, match="line 3"):
        verify_audit(io.BytesIO(first + middle + changed), checkpoint)

    # A replacement suffix can be internally consistent even though its contents changed.
    body = json.loads(changed)
    replacement = encode_record(
        {k: body[k] for k in ("event", "mission_id", "timestamp_utc", "details")}, checkpoint
    )
    revised = first + middle + replacement
    assert verify_audit(io.BytesIO(revised), checkpoint).checkpoint_line == 2
    assert verify_audit(io.BytesIO(first + middle), checkpoint).records == 2
    with pytest.raises(ValueError, match="checkpoint"):
        verify_audit(io.BytesIO(revised), hashlib.sha256(last).hexdigest())


def test_legacy_append_preserves_original_bytes(log):
    original = json.loads(log.read_bytes().splitlines()[0])
    legacy = {k: original[k] for k in ("event", "mission_id", "timestamp_utc", "details")}
    prefix = json.dumps(legacy, sort_keys=True).encode() + b"\r\n"
    log.write_bytes(prefix)
    write_audit_record(
        mission_id=UUID(log.stem), event="step", details={}, log_directory=log.parent
    )
    data = log.read_bytes()
    assert data.startswith(prefix)
    assert json.loads(data[len(prefix) :])["previous_sha256"] == hashlib.sha256(prefix).hexdigest()
    with pytest.raises(ValueError, match="line 1"):
        verify_audit(io.BytesIO(data))


def _hold_lock(path, ready, release, fragment):
    from nightjar.audit import _lock_ledger

    with path.with_suffix(".jsonl.lock").open("a+b") as lock:
        _lock_ledger(lock.fileno())
        if fragment:
            with path.open("ab", buffering=0) as output:
                assert output.write(fragment) == len(fragment)
                ready.set()
                release.wait(30)
        else:
            ready.set()
            release.wait(30)


@pytest.mark.parametrize("interrupted", [False, True])
def test_mission_lock_contention_and_interrupted_tail(log, interrupted):
    import multiprocessing

    from nightjar.audit import write_audit_record_best_effort
    from nightjar.audit_chain import MAX_LINE

    data = log.read_bytes()
    args = {
        "mission_id": UUID(log.stem),
        "event": "step",
        "details": {},
        "log_directory": log.parent,
    }
    fragment = b""
    if interrupted:
        previous = verify_audit(io.BytesIO(data)).head
        record = json.loads(data.splitlines()[0])
        body = {k: record[k] for k in ("event", "mission_id", "timestamp_utc")}
        body["details"] = {"payload": "x" * (MAX_LINE - 1024)}
        fragment = encode_record(body, previous)[:-64]

    ctx = multiprocessing.get_context("spawn")
    ready, release = ctx.Event(), ctx.Event()
    child = ctx.Process(target=_hold_lock, args=(log, ready, release, fragment))
    child.start()
    try:
        assert ready.wait(15)
        if interrupted:
            child.kill()
        else:
            with pytest.raises(TimeoutError):
                write_audit_record(**args)
            assert write_audit_record_best_effort(**args) is None
            assert log.read_bytes() == data
            release.set()
    finally:
        child.join(timeout=5)
        if child.is_alive():
            child.kill()
            child.join()

    write_audit_record(**args)
    result = log.read_bytes()
    if interrupted:
        prefix = data + fragment + b"\n"
        assert result.startswith(prefix)
        link = hashlib.sha256(fragment + b"\n").hexdigest()
        assert json.loads(result[len(prefix) :])["previous_sha256"] == link
        with pytest.raises(ValueError, match="line 4"):
            verify_audit(io.BytesIO(result))
    else:
        assert child.exitcode == 0
        assert verify_audit(io.BytesIO(result)).records == 4
