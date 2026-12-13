# Project Nightjar · Simulation only

[![CI](https://github.com/Deskinsm/project-nightjar/actions/workflows/ci.yml/badge.svg)](https://github.com/Deskinsm/project-nightjar/actions/workflows/ci.yml)

Nightjar is a simulation-only research project about separating AI proposals from human authorization. It does not control physical aircraft.

**Start with [Nightjar Observatory](clients/atak-plugin/offline-demo.html):** Download the HTML file and open it locally. It uses three fictional report-export examples to show why a policy result is not an approval. It never connects to a service or carries out a request.

**[Watch Mission Replay](clients/observatory/replay.html)** in a JavaScript-enabled browser after downloading the raw HTML. Scrub through four synthetic examples and select a timeline event to inspect the record. The landscape and aircraft motion are illustrations. Integrity results come from the same precomputed examples as the Evidence Inspector.

[![Mission Replay with a simulated hold over a mountain lake](docs/assets/mission-replay.jpg)](clients/observatory/replay.html)

**[Open the Evidence Inspector](clients/observatory/inspector.html)** by downloading the raw HTML file and opening it in a browser with JavaScript enabled. Script-free viewers show a static mission timeline and one expanded JSON record. Choose **Show edit** to see how a changed altitude affects line 3, then **View original** to compare. The replay and failure samples show how a consistent log can record a refusal or a failed mission.

**Open JSONL** reads one local mission log or rejection ledger in memory. Use **Guide → Save sample JSONL** to try this with a fictional case. Each import starts **Unverified**. Select **Verify file** to check every line of a v1 chain locally with Web Crypto. Try saving and reopening the edited sample to find the first break at line 3.

For stronger evidence, enter a trusted checkpoint (64 lowercase hexadecimal characters) saved independently before review. A match covers history through that line. Later records receive consistency checks only. Without a checkpoint, a rewritten chain or a missing suffix can pass. Use [the offline CLI verifier](#verify-audit-evidence-offline) if Web Crypto is unavailable or the file exceeds browser limits.

- Only use trusted copies of the inspector. It makes no network requests and stores no file contents in browser storage. Copy buttons write to the system clipboard. **Close file** returns to the examples.
- The timeline follows file order. Filter refusals by reason and mission ID, including records with no ID. The JSON tab shows the original line for imports. The summary abbreviates long fields.
- Choose a completed, newline-terminated UTF-8 file. Limits are 8 MiB per file, 5,000 records, 1 MiB per line, 32 levels of nesting and a per-record complexity limit. Use a smaller evidence copy for inspection and retain the original for verification.
- Structural checks reject malformed records, duplicate keys, unsupported chain formats, mixed mission IDs within a lifecycle log and mixed legacy/chained files. A failed import leaves the prior view visible. Legacy logs can be viewed separately.
- Browser previews without JavaScript only display the static example. After an editable install, run `python clients/observatory/samples.py` from the repository root to refresh embedded examples.

> **Constitution:** An intelligent planner may propose actions. Only deterministic policy and cryptographic human authorization may permit execution.

Nightjar is intentionally divided into four trust layers:

1. **Planner**: proposes a structured mission and is treated as untrusted.
2. **Schema and policy**: validate the mission and enforce deterministic safety limits.
3. **Authorization**: verifies a mission-bound Ed25519 approval and atomically consumes its nonce.
4. **Executor**: receives only validated and policy-approved missions through narrowly defined execution boundaries. Signed execution paths additionally require explicit cryptographic authorization.

The current repository contains two execution paths that share the same authorization boundary:

- **Signed dry-run path:** deterministic policy, mission-bound Ed25519 authorization, replay protection, and dry-run execution.
- **Restricted PX4 simulation path:** the same signed authorization and policy checks, followed by a constrained MAVSDK executor supporting takeoff, hold, and land. Approval consumption occurs inside the executor so unsupported actions are rejected before the nonce is spent.

Nightjar remains a research and simulation project. It has **not** controlled a physical aircraft.

## Safety boundary

The planner must never directly:

- call MAVSDK or MAVLink
- arm a vehicle
- modify autopilot parameters
- alter geofences or failsafes
- execute shell commands
- approve its own output

Human approval remains mandatory before execution.

## Repository map


Key security and execution components:

- `src/nightjar/models.py`: strict typed mission schema
- `src/nightjar/policy.py`: deterministic per-action and aggregate mission limits
- `src/nightjar/security.py`: canonical mission and policy hashing
- `src/nightjar/approval.py`: Ed25519 approval envelopes
- `src/nightjar/authorization.py`: verification and one-time consumption
- `src/nightjar/replay.py`: atomic SQLite replay protection
- `src/nightjar/cli.py`: fail-closed signed dry-run execution
- `src/nightjar/mavsdk_executor.py`: restricted PX4/MAVSDK simulation executor

## Requirements

- Python 3.10+
- Git
- PowerShell, Bash, or another terminal

## Start on Windows PowerShell

```powershell
git clone https://github.com/Deskinsm/project-nightjar.git
cd project-nightjar
py -3.10 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
pytest
nightjar validate .\missions\example_mission.json
```

## Start on macOS or Linux

```bash
git clone https://github.com/Deskinsm/project-nightjar.git
cd project-nightjar
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
pytest
nightjar validate missions/example_mission.json
```
For an offline Ed25519 key pair on POSIX, see the [key generation guide](docs/key-custody.md#offline-key-generation). The [human review guide](docs/key-custody.md#offline-human-approval) explains how to sign a v2 proposal with `nightjar approve`. Enrollment is separate. The current `run` command cannot consume v2 approvals.

### Optional PX4/MAVSDK simulation support

MAVSDK is intentionally kept outside the core dependency set.

Install the optional flight dependencies with:

```bash
pip install -e ".[dev,flight]"
```

The restricted MAVSDK executor currently supports only `takeoff`, `hold`, and `land`. `goto` and `return_home` are rejected until their coordinate and behavioral semantics are implemented explicitly.


## Current behavior

`nightjar validate` checks mission structure, supported actions, per-action limits, aggregate mission budgets, state transitions, mission termination, and unknown fields.

Aggregate policy controls include total hold time, total horizontal travel, total `goto` actions, and total mission action count.

`nightjar run` requires a signed, mission-bound approval envelope. The approval binds the mission hash, policy hash, executor, validity window, and nonce. A successfully verified approval is consumed exactly once.

Supported executors:

- `dry-run`: verifies and consumes the approval, then simulates the mission without contacting a vehicle.
- `mavsdk`: passes the approval, trusted public key, nonce store, and policy limits into the restricted `MavsdkExecutor`. Capability and policy checks occur before the nonce is consumed. The default endpoint is the loopback PX4 simulation address (`udpin://127.0.0.1:14540`).

A restricted simulation mission containing only takeoff, hold, and land is provided at `missions/mavsdk_simulation_mission.json`. The existing `example_mission.json` includes `return_home`, which the MAVSDK executor rejects.

The restricted `MavsdkExecutor`:

- runs deterministic policy validation before MAVSDK system creation
- rejects unsupported actions (including `goto` and `return_home`) before connecting to PX4 and before consuming the approval
- supports takeoff, hold, and land
- waits for relative-altitude telemetry before completing takeoff
- waits for landing telemetry before completing land
- records mission and action lifecycle events in the audit log
- performs telemetry-based recovery on failure after arming

Approval consumption for the MAVSDK path happens inside the executor before any connection or flight attempt. If the connection or flight later fails, the approval has already been consumed even though the CLI only prints “Signed approval verified and consumed.” after a successful completion. A failed run (exit code 5) still spends the nonce; retries require a fresh signed approval.

The signed CLI path and the restricted MAVSDK executor are now connected for this limited simulation surface.

The repository does not include a private signing key or reusable approval envelope. Tests generate ephemeral Ed25519 keys in temporary directories.

See `docs/project-record.md` for the full architecture, verified milestones, and known limitations.

## Verify audit evidence offline

Use a completed mission log or a stable copy of the rejection ledger.
Before upgrading, archive old unchained logs separately while writers are stopped.
The verifier rejects legacy and mixed files.

```sh
nightjar audit verify audit.jsonl
nightjar audit verify audit.jsonl --checkpoint "$TRUSTED_HEAD"
```

Keep the first command's `head` with the file identity in a separate trusted
location when collecting evidence. Supply that saved value on later checks.
A matching checkpoint protects the prefix through the reported line and allows
later appends. Without it, a truncated or completely rewritten chain can pass.
See [the chain format and limits](docs/project-record.md#audit-chain-verification).

## PX4 acceptance harness

A repeatable acceptance check lives at `scripts/px4_acceptance_harness.py`. It generates ephemeral keys, issues fresh approvals, invokes the actual CLI (or an acceptance-only adapter for the failure case), and writes a reviewable evidence bundle. Private keys stay in a temporary directory and are never copied into the bundle. The mission, approvals, and public key are preserved.

Prerequisites:

- Nightjar installed with the flight extra (`pip install -e ".[dev,flight]"`)
- PX4 software simulation already running and reachable at `udpin://127.0.0.1:14540`

Run:

```bash
python scripts/px4_acceptance_harness.py
```

The harness produces `evidence/px4-acceptance-<timestamp>/` containing a `SUMMARY.md`, a `manifest.json` (commit SHA, dependency versions, platform), and one directory per scenario with the exact command, exit code, stdout, stderr, result, and audit log when produced.

Scenarios are judged by outcome, not exit code alone:

| Scenario | Required evidence |
|---|---|
| Signed mission | Exit 0, success message, and a `mission_completed` audit record |
| Replayed approval | Exit 4, “already been used” rejection, and no per-mission audit file (supporting evidence that the executor did not reach `mission_started`; direct proof that system creation never occurs lives in the regression tests) |
| Controlled failure | Exit 5, the acceptance-only injected error visible in stdout and audit, `recovery_status == "landing_confirmed"`, and no recovery error |

The controlled-failure case uses `scripts/acceptance_failure_adapter.py`, which is not part of the normal execution path. It constructs a normal `MavsdkExecutor` with a sleep function that raises during hold. The connection remains available so recovery can land the vehicle. Inherited fault-injection environment variables are cleared for the success and replay scenarios.

The replay scenario also preserves `rejections.jsonl` when available. This [shared CLI ledger](docs/project-record.md#cli-rejection-ledger) records denials independently of mission lifecycle logs.

The harness isolates the platform-appropriate audit directory by setting both `XDG_STATE_HOME` and `LOCALAPPDATA`, and fails acceptance when a required audit log is missing.

Acceptance uses a fresh PX4 boot before the recovery scenario. Set `NIGHTJAR_PX4_RESTART_CMD` to a command that stops the current PX4 and starts a new, armable instance. See `docs/px4-acceptance.md` for the procedure used to produce the Phase 1 evidence and for the timing note on simulator restart.

## Phase 1 status

The authorized simulation path has been demonstrated against PX4 software simulation on commit `52d6a14`:

- Signed CLI mission completes with telemetry-confirmed landing
- Replayed approval is rejected before another connection
- An injected airborne failure triggers landing recovery and preserves the original error

Acceptance uses a fresh PX4 boot before the recovery scenario. See `docs/px4-acceptance.md` for the procedure, the restart scripts, and the timing note on simulator restart.

Executable `goto`, `return_home`, ATAK execution, distributed replay protection, and physical-flight readiness remain outside the current simulation v1 boundary.

## Personal records

Do not commit TRUST certificates, registration documents, identification, authentication tokens, API keys, or real flight logs containing sensitive location data. The repository ignores common certificate and private-record paths by default.


## Ubuntu 22.04 prerequisites

```bash
sudo apt update
sudo apt install -y unzip python3-venv python3-pip git build-essential
```

This repository version is compatible with Ubuntu 22.04's default Python 3.10.
