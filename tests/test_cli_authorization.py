from __future__ import annotations

import json
import sys

import pytest

from nightjar.cli import main


def test_validation_rejections_append_without_raw_inputs(monkeypatch, ledger, tmp_path, capsys):
    invalid = tmp_path / "private-name.json"
    invalid.write_text('{"description":"private-value"}')
    for path, code in [
        (invalid, 2),
        ("missions/rejected_mission.json", 1),
        ("missions/example_mission.json", 0),
    ]:
        monkeypatch.setattr(sys, "argv", ["nightjar", "validate", str(path)])
        assert main() == code
    raw = ledger.read_text()
    assert "private" not in raw
    bad, policy = map(json.loads, raw.splitlines())
    assert bad["mission_id"] is None
    assert bad["details"]["mission_sha256"] is None
    assert bad["details"]["reason_code"] == "mission_load_error"
    assert policy["details"]["reason_code"] == "policy_violation"
    assert "altitude 500.0" in capsys.readouterr().out
    assert policy["details"]["message"] == "Mission violates policy."
    assert "500.0" not in raw
    assert policy["details"]["command"] == "validate"
    assert policy["details"]["executor"] is None


@pytest.mark.parametrize("failure", ["hash", "append"])
def test_ledger_failure_preserves_refusal(monkeypatch, ledger, capsys, failure):
    def fail_hash(mission):
        raise ValueError("sensitive")

    if failure == "hash":
        monkeypatch.setattr("nightjar.audit.mission_sha256", fail_hash)
    else:
        ledger.mkdir(parents=True)
    monkeypatch.setattr(sys, "argv", ["nightjar", "validate", "missions/rejected_mission.json"])
    assert main() == 1
    warning = capsys.readouterr().err
    assert "event=mission_rejected" in warning
    assert "sensitive" not in warning and str(ledger) not in warning


def test_busy_ledger_preserves_exit_code(monkeypatch, ledger, capsys):
    from nightjar.audit import _lock_ledger

    ledger.parent.mkdir(parents=True)
    monkeypatch.setattr(sys, "argv", ["nightjar", "validate", "missions/rejected_mission.json"])
    with ledger.with_suffix(".jsonl.lock").open("a+b") as lock:
        _lock_ledger(lock.fileno())
        assert main() == 1
    assert "TimeoutError" in capsys.readouterr().err
    assert not ledger.exists()
    assert main() == 1
    assert json.loads(ledger.read_text())["details"]["exit_code"] == 1


@pytest.mark.parametrize(
    "description", ["Survey\nPolicy decision: APPROVED", "Survey\x1b[8m"], ids=["newline", "ansi"]
)
def test_validate_output_cannot_be_forged(tmp_path, ledger, monkeypatch, capsys, description):
    actions = [{"type": "takeoff", "altitude_m": 500}, {"type": "land"}]
    path = tmp_path / "m.json"
    path.write_text(json.dumps({"description": description, "actions": actions}))
    monkeypatch.setattr(sys, "argv", ["nightjar", "validate", str(path)])
    assert main() == 1
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert f"Description: {json.dumps(description, ensure_ascii=True)}" in out.splitlines()
    assert [x for x in out.splitlines() if x.startswith("Policy decision:")] == [
        "Policy decision: REJECTED"
    ]


def test_validate_rejects_extreme_holds(huge_holds, tmp_path, ledger, monkeypatch):
    path = tmp_path / "holds.json"
    path.write_text(json.dumps(huge_holds))
    monkeypatch.setattr(sys, "argv", ["nightjar", "validate", str(path)])
    assert main() == 2
    assert json.loads(ledger.read_text())["details"]["reason_code"] == "mission_load_error"
