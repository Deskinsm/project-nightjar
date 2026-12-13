"""Nightjar Forensics — read-only analytics for rejections.jsonl.

Phase 1: summarize an existing rejection ledger. Evidence is unverified.
This tool never modifies the input and never infers intent from a refusal.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Stable codes from nightjar.audit.Rejection. Keep in sync with that enum.
# Unknown codes are counted as unrecognized and never printed.
KNOWN_REASON_CODES = frozenset(
    {
        "policy_violation",
        "mission_load_error",
        "authorization_load_error",
        "approval_invalid",
        "approval_replay",
        "nonce_store_error",
        "admission_closed",
        "executor_disabled",
        "unsupported_action",
        "mavsdk_policy_rejected",
        "home_unavailable",
        "home_mismatch",
    }
)

_HEX64 = frozenset("0123456789abcdef")
MAX_LINE = 1024 * 1024  # Bound a single line so a huge ledger cannot force an unbounded read.


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in _HEX64 for c in value)


def _loads_strict(line: str) -> Any:
    """Parse one JSON value and reject duplicate keys at every level."""

    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        seen: set[str] = set()
        for key, _value in pairs:
            if key in seen:
                raise ValueError("duplicate JSON key")
            seen.add(key)
        return dict(pairs)

    return json.loads(line, object_pairs_hook=reject_duplicates)


def _parse_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        # Accept the forms Nightjar writes (ISO-8601 UTC, with or without Z).
        normalized = value.replace("Z", "+00:00")
        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            return None
        # Extreme values can raise OverflowError on conversion.
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def _iter_lines(path: Path) -> Iterator[str | None]:
    """Yield decoded lines, or None for an oversized line. Raise on bad UTF-8.

    Memory stays bounded: one line at a time, and a line longer than MAX_LINE
    is discarded without being fully retained.
    """
    with path.open("rb") as handle:
        while True:
            chunk = handle.readline(MAX_LINE + 1)
            if not chunk:
                return
            too_long = len(chunk) > MAX_LINE or (
                len(chunk) == MAX_LINE + 1 and not chunk.endswith(b"\n")
            )
            if too_long:
                if not chunk.endswith(b"\n"):
                    while True:
                        more = handle.read(8192)
                        if not more:
                            break
                        newline = more.find(b"\n")
                        if newline >= 0:
                            extra = len(more) - newline - 1
                            if extra:
                                handle.seek(handle.tell() - extra)
                            break
                yield None
                continue
            yield chunk.decode("utf-8")


def analyze(path: Path) -> dict[str, Any]:
    """Return an aggregate report. Does not include raw record payloads or paths."""
    total_lines = 0
    valid = 0
    malformed = 0
    non_rejection = 0
    missing_timestamp = 0
    unrecognized = 0
    reasons: Counter[str] = Counter()
    hashes: Counter[str] = Counter()
    daily: Counter[str] = Counter()
    timestamps_min: datetime | None = None
    timestamps_max: datetime | None = None
    replay = 0

    try:
        for raw in _iter_lines(path):
            total_lines += 1
            if raw is None:
                malformed += 1
                continue
            line = raw.strip()
            if not line:
                malformed += 1
                continue
            try:
                record = _loads_strict(line)
            except (json.JSONDecodeError, ValueError, RecursionError):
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

            mission_hash = details.get("mission_sha256")
            if mission_hash is not None and not _is_hex64(mission_hash):
                malformed += 1
                continue

            ts = _parse_timestamp(record.get("timestamp_utc"))
            if ts is None:
                # Otherwise usable rejection, but missing a usable timestamp.
                missing_timestamp += 1

            valid += 1
            if reason in KNOWN_REASON_CODES:
                reasons[reason] += 1
                if reason == "approval_replay":
                    replay += 1
            else:
                unrecognized += 1
                reasons["unrecognized"] += 1

            if _is_hex64(mission_hash):
                hashes[mission_hash] += 1

            if ts is not None:
                if timestamps_min is None or ts < timestamps_min:
                    timestamps_min = ts
                if timestamps_max is None or ts > timestamps_max:
                    timestamps_max = ts
                daily[ts.date().isoformat()] += 1
    except UnicodeDecodeError:
        return _incomplete_decode_report(path)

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
    if timestamps_min is not None and timestamps_max is not None:
        date_range = {
            "start_utc": timestamps_min.isoformat(),
            "end_utc": timestamps_max.isoformat(),
        }

    incomplete = malformed > 0 or non_rejection > 0 or missing_timestamp > 0 or unrecognized > 0
    return {
        "unverified": True,
        "incomplete": incomplete,
        "total_lines": total_lines,
        "valid_rejections": valid,
        "malformed_records": malformed,
        "non_rejection_records": non_rejection,
        "missing_timestamp_records": missing_timestamp,
        "unrecognized_reason_codes": unrecognized,
        "reason_breakdown": reason_breakdown,
        "unique_mission_hashes": unique_hashes,
        "repeated_mission_hashes": repeated_hashes,
        "repeated_hash_occurrences": repeated_occurrences,
        "approval_replay_count": replay,
        "date_range_utc": date_range,
        "daily_counts_utc": [{"date": day, "count": daily[day]} for day in sorted(daily)],
        "notes": [
            "Evidence is unverified. This tool does not check chain integrity or signatures.",
            "Percentages use valid rejections as the only denominator.",
            "No rejection rate against missions is calculated.",
            "Malformed and non-rejection lines are excluded from aggregates and reported separately.",
            "Unknown reason codes are counted as unrecognized and their values are not printed.",
            "Raw payloads, free-text messages, and source paths are not reproduced.",
            "Duplicate JSON keys, oversized lines, and unconvertible timestamps are malformed or incomplete.",
            "The ledger is streamed one bounded line at a time.",
        ],
    }


def _incomplete_decode_report(path: Path) -> dict[str, Any]:
    """Whole-file UTF-8 failure. Path is not included in the report."""
    del path  # intentionally unused in the report
    return {
        "unverified": True,
        "incomplete": True,
        "total_lines": None,
        "valid_rejections": 0,
        "malformed_records": 1,
        "non_rejection_records": 0,
        "missing_timestamp_records": 0,
        "unrecognized_reason_codes": 0,
        "reason_breakdown": [],
        "unique_mission_hashes": 0,
        "repeated_mission_hashes": 0,
        "repeated_hash_occurrences": 0,
        "approval_replay_count": 0,
        "date_range_utc": None,
        "daily_counts_utc": [],
        "notes": [
            "Evidence is unverified.",
            "The file is not valid UTF-8. No records were aggregated.",
            "Raw payloads and source paths are not reproduced.",
        ],
    }


def _print_human(report: dict[str, Any]) -> None:
    print("Nightjar Forensics — rejection ledger summary")
    print("Evidence status: UNVERIFIED")
    if report["incomplete"]:
        print(
            "Analysis status: INCOMPLETE (malformed, unrecognized, or non-rejection lines present)"
        )
    else:
        print("Analysis status: complete for well-formed rejection records")
    print()
    print(
        f"Total lines: {report['total_lines'] if report['total_lines'] is not None else 'unavailable'}"
    )
    print(f"Valid rejections: {report['valid_rejections']}")
    print(f"Malformed records: {report['malformed_records']}")
    print(f"Non-rejection records: {report['non_rejection_records']}")
    print(f"Valid records missing a usable timestamp: {report['missing_timestamp_records']}")
    print(f"Unrecognized reason codes: {report['unrecognized_reason_codes']}")
    print()
    print("Reason breakdown (percentage of valid rejections):")
    if not report["reason_breakdown"]:
        print("  (none)")
    else:
        for item in report["reason_breakdown"]:
            # Only known codes and the literal "unrecognized" are ever printed.
            print(f"  {item['reason_code']}: {item['count']} ({item['percentage_of_valid']:.2f}%)")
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


def _refuse_json_path(ledger: Path, output: Path) -> str | None:
    """Return an error message if the JSON path is unsafe, else None."""
    try:
        ledger_resolved = ledger.resolve()
        output_resolved = output.resolve()
    except OSError as exc:
        return f"Could not resolve output path: {type(exc).__name__}"
    if ledger_resolved == output_resolved:
        return "Refusing to write the report over the input ledger."
    if output.exists():
        return "Refusing to overwrite an existing file. Choose a new path."
    return None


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
        help="Write a JSON report to PATH. Refuses to overwrite the ledger or any existing file.",
    )
    args = parser.parse_args(argv)

    if not args.ledger.is_file():
        print(f"Ledger not found: {args.ledger}", file=sys.stderr)
        return 2

    if args.json is not None:
        problem = _refuse_json_path(args.ledger, args.json)
        if problem:
            print(problem, file=sys.stderr)
            return 2

    report = analyze(args.ledger)
    _print_human(report)

    if args.json is not None:
        problem = _refuse_json_path(args.ledger, args.json)
        if problem:
            print(problem, file=sys.stderr)
            return 2
        try:
            # "x" makes the no-overwrite check atomic with the create.
            with args.json.open("x", encoding="utf-8") as handle:
                handle.write(json.dumps(report, indent=2) + "\n")
        except FileExistsError:
            print("Refusing to overwrite an existing file. Choose a new path.", file=sys.stderr)
            return 2
        print("\nJSON report written.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
