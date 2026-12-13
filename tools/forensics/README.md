# Nightjar Forensics

Standalone, read-only analytics for existing Nightjar `rejections.jsonl` ledgers.

Phase 1 produces aggregate summaries only. It does not verify chain integrity, signatures, or completeness, and it does not infer intent from a refusal.

## Usage

```bash
python tools/forensics/nightjar_forensics.py path/to/rejections.jsonl
python tools/forensics/nightjar_forensics.py path/to/rejections.jsonl --json report.json
```

The ledger is never modified. `--json` writes a separate report file.

## What it reports

- Total lines and valid `mission_rejected` count
- Breakdown by stable `reason_code`, with percentage of valid rejections
- Unique and repeated `mission_sha256` values (null hashes excluded)
- `approval_replay` count
- UTC date range and daily rejection counts
- Explicit malformed and non-rejection line counts
- Incomplete-analysis flag when any line could not be used

## Limitations

- Evidence is unverified. Use `nightjar audit verify` with a retained checkpoint for integrity checks.
- Percentages use only the count of valid rejections as the denominator. No rejection rate against missions is calculated.
- Raw payloads, free-text messages, paths, and telemetry are not reproduced.
- Best-effort ledgers may be incomplete; a missing line is not detectable here.
- Malformed or non-rejection lines are excluded from aggregates and reported separately.

## Tests

```bash
python -m pytest tools/forensics/tests -q
```

Synthetic fixtures live under `tools/forensics/tests/fixtures/`.
