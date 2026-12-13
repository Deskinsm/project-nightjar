from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

# Allow running tests without installing the package. Stays inside tools/forensics/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from nightjar_forensics import analyze, main  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"


def test_analyze_sample_ledger() -> None:
    report = analyze(FIXTURES / "sample_rejections.jsonl")

    assert report["unverified"] is True
    assert report["incomplete"] is True
    assert report["total_lines"] == 6
    assert report["valid_rejections"] == 4
    assert report["malformed_records"] == 1
    assert report["non_rejection_records"] == 1
    assert report["approval_replay_count"] == 1
    assert report["unique_mission_hashes"] == 2
    assert report["repeated_mission_hashes"] == 1

    reasons = {item["reason_code"]: item for item in report["reason_breakdown"]}
    assert reasons["policy_violation"]["count"] == 2
    assert reasons["policy_violation"]["percentage_of_valid"] == 50.0
    assert reasons["approval_replay"]["count"] == 1
    assert reasons["mission_load_error"]["count"] == 1

    assert report["date_range_utc"]["start_utc"].startswith("2026-12-01")
    assert report["date_range_utc"]["end_utc"].startswith("2026-12-02")
    daily = {item["date"]: item["count"] for item in report["daily_counts_utc"]}
    assert daily["2026-12-01"] == 2
    assert daily["2026-12-02"] == 2

    # No raw message or payload leakage in the aggregate.
    serialized = json.dumps(report)
    assert "Mission violates policy" not in serialized
    assert "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" not in serialized


def test_empty_ledger(tmp_path: Path) -> None:
    path = tmp_path / "empty.jsonl"
    path.write_text("", encoding="utf-8")
    report = analyze(path)
    assert report["valid_rejections"] == 0
    assert report["reason_breakdown"] == []
    assert report["date_range_utc"] is None
    assert report["incomplete"] is False


def test_cli_json_export(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ledger = FIXTURES / "sample_rejections.jsonl"
    out = tmp_path / "report.json"
    code = main([str(ledger), "--json", str(out)])
    assert code == 0
    captured = capsys.readouterr().out
    assert "UNVERIFIED" in captured
    assert "INCOMPLETE" in captured
    assert "approval_replay" in captured
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["valid_rejections"] == 4
    assert payload["unverified"] is True


def test_missing_ledger(tmp_path: Path) -> None:
    code = main([str(tmp_path / "missing.jsonl")])
    assert code == 2
