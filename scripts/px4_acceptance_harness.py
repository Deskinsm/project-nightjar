#!/usr/bin/env python3
"""Legacy v1 dispatch retired. Historical source remains in Git."""

import shutil
from pathlib import Path


def write_scenario(
    bundle: Path,
    name: str,
    *,
    command: list[str],
    exit_code: int,
    stdout: str,
    stderr: str,
    audit_src: Path | None,
    notes: str,
    passed: bool,
    detail: str,
    rejection_src: Path | None = None,
) -> dict:
    scenario_dir = bundle / name
    scenario_dir.mkdir(parents=True, exist_ok=True)

    (scenario_dir / "command.txt").write_text(" ".join(command) + "\n", encoding="utf-8")
    (scenario_dir / "exit_code.txt").write_text(str(exit_code) + "\n", encoding="utf-8")
    (scenario_dir / "stdout.txt").write_text(stdout, encoding="utf-8")
    (scenario_dir / "stderr.txt").write_text(stderr, encoding="utf-8")
    (scenario_dir / "notes.txt").write_text(notes + "\n", encoding="utf-8")
    (scenario_dir / "result.txt").write_text(
        f"{'PASS' if passed else 'FAIL'}: {detail}\n",
        encoding="utf-8",
    )

    if audit_src is not None:
        shutil.copy2(audit_src, scenario_dir / "audit.jsonl")

    rejection_present = rejection_src is not None and rejection_src.is_file()
    if rejection_present:
        shutil.copy2(rejection_src, scenario_dir / "rejections.jsonl")

    return {
        "rejection_ledger_present": rejection_present,
        "name": name,
        "exit_code": exit_code,
        "command": command,
        "audit_present": audit_src is not None,
        "passed": passed,
        "detail": detail,
        "notes": notes,
    }


def main() -> int:
    print("Legacy v1 dispatch retired. PX4 acceptance is disabled pending supervised integration.")
    return 4


if __name__ == "__main__":
    raise SystemExit(main())
