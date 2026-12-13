# Nightjar Forensics

Standalone, read-only analytics for existing Nightjar `rejections.jsonl` ledgers.

Phase 1 produces aggregate summaries only. It does not verify chain integrity, signatures, or completeness, and it does not infer intent from a refusal.

## Usage

```bash
python tools/forensics/nightjar_forensics.py path/to/rejections.jsonl
python tools/forensics/nightjar_forensics.py path/to/rejections.jsonl --json report.json
```

The ledger is never modified. `--json` writes a separate report file. It refuses to write to the input ledger path and refuses to overwrite any existing file.

## What it reports

- Total lines and valid `mission_rejected` count
- Breakdown by stable `reason_code`, with percentage of valid rejections
- Unknown reason codes counted as `unrecognized` (values are never printed)
- Unique and repeated `mission_sha256` values (null hashes excluded; non-hex hashes are malformed)
- `approval_replay` count
- UTC date range and daily rejection counts
- Explicit malformed, non-rejection, missing-timestamp, and unrecognized counts
- Incomplete-analysis flag when any line could not be fully used

## Limitations

- Evidence is unverified. Use `nightjar audit verify` with a retained checkpoint for integrity checks.
- Percentages use only the count of valid rejections as the denominator. No rejection rate against missions is calculated.
- Raw payloads, free-text messages, paths, and telemetry are not reproduced.
- Best-effort ledgers may be incomplete; a missing line is not detectable here.
- Malformed or non-rejection lines are excluded from aggregates and reported separately.
- The file must be valid UTF-8. Invalid bytes mark the analysis incomplete and stop aggregation.

## Tests

These tests are not collected by the default `pytest` invocation (`testpaths = ["tests"]` in `pyproject.toml`). Run them explicitly:

```bash
python -m pytest tools/forensics/tests -q
```

Synthetic fixtures live under `tools/forensics/tests/fixtures/` and are built with `nightjar.audit_chain.encode_record`.

### CI note

Making CI run these tests requires a one-line change outside `tools/forensics/` (either `testpaths` in `pyproject.toml` or an extra step in `.github/workflows/ci.yml`). That change is not included here. Options:

1. Add `tools/forensics/tests` to `testpaths` in `pyproject.toml`.
2. Add a CI step: `python -m pytest tools/forensics/tests`.

Either is a small, explicit exception to the “no changes outside tools/forensics/” rule.
