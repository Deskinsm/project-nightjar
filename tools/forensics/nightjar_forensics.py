#!/usr/bin/env python3
"""Nightjar Forensics — read-only analytics for rejections.jsonl.

Phase 1: summarize an existing rejection ledger. Evidence is unverified.
This tool never modifies the input and never infers intent from a refusal.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _parse_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        # Accept the forms Nightjar writes (ISO-8601 UTC, with or without Z).
        normalized = value.replace("Z", "+00:00")
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def analyze(path: Path) -> dict[str, Any]:
    """Return an aggregate report. Does not include raw record payloads."""
    total_lines = 0
    valid = 0
    malformed = 0
    non_rejection = 0
    reasons: Counter[str] = Counter()
    hashes: Counter[str] = Counter()
    daily: Counter[str] = Counter()
    timestamps: list[datetime] = []
    replay = 0

    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            total_lines += 1
            line = raw.strip()
            if not line:
                malformed += 1
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                malformed += 1
                continue
            if not isinstance(record, dict):
                malformed += 1
                continue
            if record.get("event") != "mission_rejected":
                non_rejection += 1
                continue
            details = record.get("details")
            if not isinstance(details, dict):
                malformed += 1
                continue
            reason = details.get("reason_code")
            if not isinstance(reason, str) or not reason:
                malformed += 1
                continue

            valid += 1
            reasons[reason] += 1
            if reason == "approval_replay":
                replay += 1

            mission_hash = details.get("mission_sha256")
            if isinstance(mission_hash, str) and len(mission_hash) == 64:
                hashes[mission_hash] += 1

            ts = _parse_timestamp(record.get("timestamp_utc"))
            if ts is not None:
                timestamps.append(ts)
                daily[ts.date().isoformat()] += 1

    unique_hashes = len(hashes)
    repeated_hashes = sum(1 for count in hashes.values() if count > 1)
    repeated_occurrences = sum(count for count in hashes.values() if count > 1)

    reason_breakdown = []
    for code, count in reasons.most_common():
        pct = (count / valid * 100.0) if valid else 0.0
        reason_breakdown.append(
            {
                "reason_code": code,
                "count": count,
                "percentage_of_valid": round(pct, 2),
            }
        )

    date_range = None
    if timestamps:
        start = min(timestamps)
        end = max(timestamps)
        date_range = {
            "start_utc": start.isoformat(),
            "end_utc": end.isoformat(),
        }

    incomplete = malformed > 0 or non_rejection > 0
    return {
        "source": str(path),
        "unverified": True,
        "incomplete": incomplete,
        "total_lines": total_lines,
        "valid_rejections": valid,
        "malformed_records": malformed,
        "non_rejection_records": non_rejection,
        "reason_breakdown": reason_breakdown,
        "unique_mission_hashes": unique_hashes,
        "repeated_mission_hashes": repeated_hashes,
        "repeated_hash_occurrences": repeated_occurrences,
        "approval_replay_count": replay,
        "date_range_utc": date_range,
        "daily_counts_utc": [
            {"date": day, "count": daily[day]} for day in sorted(daily)
        ],
        "notes": [
            "Evidence is unverified. This tool does not check chain integrity or signatures.",
            "Percentages use valid rejections as the only denominator.",
            "No rejection rate against missions is calculated.",
            "Malformed and non-rejection lines are excluded from aggregates and reported separately.",
            "Raw payloads and free-text messages are not reproduced.",
        ],
    }


def _print_human(report: dict[str, Any]) -> None:
    print("Nightjar Forensics — rejection ledger summary")
    print("Evidence status: UNVERIFIED")
    if report["incomplete"]:
        print("Analysis status: INCOMPLETE (malformed or non-rejection lines present)")
    else:
        print("Analysis status: complete for well-formed rejection records")
    print()
    print(f"Source: {report['source']}")
    print(f"Total lines: {report['total_lines']}")
    print(f"Valid rejections: {report['valid_rejections']}")
    print(f"Malformed records: {report['malformed_records']}")
    print(f"Non-rejection records: {report['non_rejection_records']}")
    print()
    print("Reason breakdown (percentage of valid rejections):")
    if not report["reason_breakdown"]:
        print("  (none)")
    else:
        for item in report["reason_breakdown"]:
            print(
                f"  {item['reason_code']}: {item['count']} "
                f"({item['percentage_of_valid']:.2f}%)"
            )
    print()
    print(f"Unique mission hashes: {report['unique_mission_hashes']}")
    print(f"Repeated mission hashes: {report['repeated_mission_hashes']}")
    print(f"Occurrences of repeated hashes: {report['repeated_hash_occurrences']}")
    print(f"Approval replay rejections: {report['approval_replay_count']}")
    print()
    if report["date_range_utc"]:
        dr = report["date_range_utc"]
        print(f"Date range (UTC): {dr['start_utc']} → {dr['end_utc']}")
    else:
        print("Date range (UTC): unavailable")
    print("Daily rejection counts (UTC):")
    if not report["daily_counts_utc"]:
        print("  (none)")
    else:
        for day in report["daily_counts_utc"]:
            print(f"  {day['date']}: {day['count']}")
    print()
    print("Limitations:")
    for note in report["notes"]:
        print(f"  - {note}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="nightjar-forensics",
        description="Read-only summary of a Nightjar rejections.jsonl ledger. "
        "Evidence is treated as unverified.",
    )
    parser.add_argument("ledger", type=Path, help="Path to rejections.jsonl")
    parser.add_argument(
        "--json",
        type=Path,
        metavar="PATH",
        help="Write a JSON report to PATH (does not modify the ledger).",
    )
    args = parser.parse_args(argv)

    if not args.ledger.is_file():
        print(f"Ledger not found: {args.ledger}", file=sys.stderr)
        return 2

    report = analyze(args.ledger)
    _print_human(report)

    if args.json is not None:
        args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"\nJSON report written to {args.json}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
