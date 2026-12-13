from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

# Allow running tests without installing the package. Stays inside tools/forensics/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from nightjar_forensics import analyze, main

FIXTURES = Path(__file__).parent / "fixtures"


def test_known_reason_codes_match_rejection_enum() -> None:
    """Drift guard: a new Rejection code must be added to KNOWN_REASON_CODES."""
    from nightjar_forensics import KNOWN_REASON_CODES

    from nightjar.audit import Rejection

    assert KNOWN_REASON_CODES == {item.code for item in Rejection}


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
    assert "source" not in report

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
    assert "source" not in payload


def test_json_refuses_to_overwrite_ledger(tmp_path: Path) -> None:
    ledger = tmp_path / "victim.jsonl"
    ledger.write_text(FIXTURES.joinpath("sample_rejections.jsonl").read_text(encoding="utf-8"))
    original = ledger.read_bytes()
    code = main([str(ledger), "--json", str(ledger)])
    assert code == 2
    assert ledger.read_bytes() == original


def test_json_refuses_to_overwrite_existing_file(tmp_path: Path) -> None:
    ledger = FIXTURES / "sample_rejections.jsonl"
    existing = tmp_path / "already.json"
    existing.write_text("keep me\n", encoding="utf-8")
    code = main([str(ledger), "--json", str(existing)])
    assert code == 2
    assert existing.read_text(encoding="utf-8") == "keep me\n"


def test_unrecognized_reason_code_not_printed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    planted = "\\x1b[31mSSN 123-45-6789\\x1b[0m"
    line = json.dumps(
        {
            "timestamp_utc": "2026-12-03T00:00:00+00:00",
            "mission_id": None,
            "event": "mission_rejected",
            "details": {
                "reason_code": planted,
                "mission_sha256": None,
            },
        }
    )
    path = tmp_path / "planted.jsonl"
    path.write_text(line + "\n", encoding="utf-8")
    report = analyze(path)
    assert report["unrecognized_reason_codes"] == 1
    assert report["incomplete"] is True
    assert any(item["reason_code"] == "unrecognized" for item in report["reason_breakdown"])
    code = main([str(path)])
    assert code == 0
    out = capsys.readouterr().out
    assert planted not in out
    assert "SSN" not in out
    assert "unrecognized" in out


def test_invalid_utf8_is_malformed(tmp_path: Path) -> None:
    path = tmp_path / "bad.jsonl"
    path.write_bytes(b"\xff\xfe not utf-8\n")
    report = analyze(path)
    assert report["incomplete"] is True
    assert report["malformed_records"] == 1
    assert report["valid_rejections"] == 0
    assert report["total_lines"] is None


def test_unparseable_timestamp_is_incomplete(tmp_path: Path) -> None:
    line = json.dumps(
        {
            "timestamp_utc": "not-a-date",
            "mission_id": None,
            "event": "mission_rejected",
            "details": {
                "reason_code": "policy_violation",
                "mission_sha256": None,
            },
        }
    )
    path = tmp_path / "bad_ts.jsonl"
    path.write_text(line + "\n", encoding="utf-8")
    report = analyze(path)
    assert report["valid_rejections"] == 1
    assert report["missing_timestamp_records"] == 1
    assert report["incomplete"] is True
    assert report["daily_counts_utc"] == []


def test_non_hex_hash_is_malformed(tmp_path: Path) -> None:
    line = json.dumps(
        {
            "timestamp_utc": "2026-12-03T00:00:00+00:00",
            "mission_id": None,
            "event": "mission_rejected",
            "details": {
                "reason_code": "policy_violation",
                "mission_sha256": "z" * 64,
            },
        }
    )
    path = tmp_path / "bad_hash.jsonl"
    path.write_text(line + "\n", encoding="utf-8")
    report = analyze(path)
    assert report["malformed_records"] == 1
    assert report["valid_rejections"] == 0
    assert report["unique_mission_hashes"] == 0
    assert report["incomplete"] is True


def test_unicode_line_separator_stays_one_record(tmp_path: Path) -> None:
    """U+2028 inside a JSON string must not split the record."""
    line = json.dumps(
        {
            "timestamp_utc": "2026-12-03T00:00:00+00:00",
            "mission_id": None,
            "event": "mission_rejected",
            "details": {
                "reason_code": "policy_violation",
                "mission_sha256": None,
                "note": "a\u2028b",
            },
        }
    )
    path = tmp_path / "u2028.jsonl"
    path.write_text(line + "\n", encoding="utf-8")
    report = analyze(path)
    assert report["total_lines"] == 1
    assert report["valid_rejections"] == 1
    assert report["malformed_records"] == 0
    assert report["incomplete"] is False


def test_duplicate_json_keys_are_malformed(tmp_path: Path) -> None:
    line = (
        '{"timestamp_utc": "2026-12-03T00:00:00+00:00", '
        '"event": "mission_rejected", "event": "mission_rejected", '
        '"details": {"reason_code": "policy_violation", "reason_code": "approval_replay", '
        '"mission_sha256": null}}\n'
    )
    path = tmp_path / "dupes.jsonl"
    path.write_text(line, encoding="utf-8")
    report = analyze(path)
    assert report["malformed_records"] == 1
    assert report["valid_rejections"] == 0
    assert report["incomplete"] is True
    assert report["approval_replay_count"] == 0


def test_timestamp_overflow_is_incomplete(tmp_path: Path) -> None:
    from nightjar_forensics import _parse_timestamp

    assert _parse_timestamp("99999-01-01T00:00:00+00:00") is None
    line = json.dumps(
        {
            "timestamp_utc": "99999-01-01T00:00:00+00:00",
            "mission_id": None,
            "event": "mission_rejected",
            "details": {"reason_code": "policy_violation", "mission_sha256": None},
        }
    )
    path = tmp_path / "overflow.jsonl"
    path.write_text(line + "\n", encoding="utf-8")
    report = analyze(path)
    assert report["valid_rejections"] == 1
    assert report["missing_timestamp_records"] == 1
    assert report["incomplete"] is True
    assert report["date_range_utc"] is None


def test_oversized_line_is_malformed_and_bounded(tmp_path: Path) -> None:
    from nightjar_forensics import MAX_LINE

    path = tmp_path / "huge.jsonl"
    with path.open("wb") as handle:
        handle.write(b"{" + b"x" * (MAX_LINE + 8) + b"\n")
        handle.write(
            json.dumps(
                {
                    "timestamp_utc": "2026-12-03T00:00:00+00:00",
                    "mission_id": None,
                    "event": "mission_rejected",
                    "details": {"reason_code": "policy_violation", "mission_sha256": None},
                }
            ).encode()
            + b"\n"
        )
    report = analyze(path)
    assert report["total_lines"] == 2
    assert report["malformed_records"] == 1
    assert report["valid_rejections"] == 1
    assert report["incomplete"] is True


def test_deeply_nested_line_is_malformed(tmp_path: Path) -> None:
    path = tmp_path / "deep.jsonl"
    with path.open("w", encoding="utf-8") as handle:
        handle.write("[" * 50_000 + "]" * 50_000 + "\n")
        handle.write(
            json.dumps(
                {
                    "timestamp_utc": "2026-12-03T00:00:00+00:00",
                    "mission_id": None,
                    "event": "mission_rejected",
                    "details": {"reason_code": "policy_violation", "mission_sha256": None},
                }
            )
            + "\n"
        )
    report = analyze(path)
    assert report["total_lines"] == 2
    assert report["malformed_records"] == 1
    assert report["valid_rejections"] == 1
    assert report["incomplete"] is True


def test_missing_ledger(tmp_path: Path) -> None:
    code = main([str(tmp_path / "missing.jsonl")])
    assert code == 2
