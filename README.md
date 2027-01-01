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

**Phase 4C · in-process simulation.** The POSIX CLI supports supervised v2
dry runs and a deterministic local model of the MAVSDK interface. Both use a
trusted administrator-enabled host. External PX4 command dispatch remains
disabled. Legacy v1 launchers refuse requests.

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
- `src/nightjar/mavsdk_executor.py`: supervised in-process simulation executor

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
For an offline Ed25519 key pair on POSIX, see the [key generation guide](docs/key-custody.md#offline-key-generation). The [human review guide](docs/key-custody.md#offline-human-approval) explains how to sign a v2 proposal with `nightjar approve`. Enrollment is separate. See [supervised dry runs](docs/key-custody.md#supervised-dry-runs) for host setup.

### Optional telemetry support

The optional SDK is used for standalone telemetry snapshots. The in-process model requires no flight extra.

Install the optional flight dependencies with:

```bash
pip install -e ".[dev,flight]"
```

The restricted MAVSDK executor currently supports only `takeoff`, `hold`, and `land`. `goto` and `return_home` are rejected until their coordinate and behavioral semantics are implemented explicitly.


## Current behavior

`nightjar validate` checks mission structure, supported actions, per-action limits, aggregate mission budgets, state transitions, mission termination, and unknown fields.

Aggregate policy controls include total hold time, total horizontal travel, total `goto` actions, and total mission action count.

With the trusted host listening, submit the exact proposal reviewed by the signer.

```sh
nightjar run missions/example_mission.json --executor dry-run --approval-file approval.json
```

The host verifies a v2 approval against its enrolled key and policy, spends the
nonce in the installation registry and rechecks admission before logging the
simulation. Caller-selected keys and nonce databases are no longer accepted.
An unavailable host returns 4. An uncertain response returns 5. Check host
evidence before retrying.

Registries now require an immutable [installation purpose](docs/key-custody.md#installation-purpose).
Archive pre-purpose installations offline and provision fresh state before upgrading.

### In-process simulation

Follow the [simulation host guide](docs/key-custody.md#supervised-in-process-simulation)
to set up a separate disposable installation and sign the example. Then run

```sh
nightjar run missions/mavsdk_simulation_mission.json --executor mavsdk-sim --in-process \
  --approval-file "$HOME/nightjar-approvals/review-01.json"
```

The signed executor must be `mavsdk-sim` and the CLI requires explicit
`--in-process` opt-in. Earlier `mavsdk` approvals require fresh review and
signing. Their signatures remain available for offline inspection.
The model exercises authorization, home checks, recovery and audit logic.
It has no vehicle connection, physics engine or external command queue.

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

## Reproducible model evidence

The [1.5 release checklist](docs/release-1.5.md) documents the AI reviews,
their open gaps and how to reproduce six synthetic scenarios. Independent human
sign-off and external simulator validation remain open.

[Verify a model or migration bundle offline](docs/release-1.5.md#verify-a-bundle-offline)
using a separately retained digest and the expected commit.
The [architecture](docs/architecture.md) explains which checks occur
before and after reservation.

## PX4 acceptance status

See the [offline Linux lab readiness check](docs/simulation-readiness.md) for preparation only.

The legacy harness and failure adapter now exit 4 before dispatch. Historical
procedures remain in [the acceptance record](docs/px4-acceptance.md). A
supervised transport would still need independent stop-ordering and timing tests
before new PX4 acceptance evidence can be collected. The current proposal is
[blocked](docs/decisions/0001-block-external-px4-transport.md) because unmodified
PX4 cannot meet the strict stop rule.

## Phase 1 status

The authorized simulation path has been demonstrated against PX4 software simulation on commit `52d6a14`:

- Legacy v1 acceptance mission completes with telemetry-confirmed landing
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
