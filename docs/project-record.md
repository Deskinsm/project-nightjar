# Project Nightjar Record

## Project Mission

Project Nightjar explores a safety-first architecture for AI-assisted drone mission planning and execution.

The central design principle is:

> An intelligent planner may propose actions, but deterministic policy and cryptographic human authorization decide what may reach an executor.

Nightjar is currently a research and simulation project. It is not production flight software and has not been tested on a physical aircraft.

## Safety Architecture

Nightjar’s execution path is:

1. Human instruction
2. LLM or other untrusted planner
3. Strict mission schema
4. Deterministic policy engine
5. Mission and policy hashing
6. Signed human approval
7. Signature, expiration, executor, and replay verification
8. Executor
9. PX4 through MAVSDK or MAVLink

The planner is treated as untrusted input.

The planner does not receive direct access to:

- Motors or flight-control commands
- MAVSDK or MAVLink
- The operating-system shell
- Policy configuration
- Approval-signing keys

## Threat Model

Nightjar is designed to reduce risks arising from:

- Invalid or malformed mission plans
- Planner hallucinations
- Missions exceeding configured safety limits
- Unauthorized executor selection
- Approval reuse or replay
- Mission modification after approval
- Policy modification after approval
- Expired approvals
- Untrusted signing keys
- Unnecessary network exposure

The current architecture does not claim to defend against a fully compromised executor host, compromised signing authority, malicious PX4 firmware, or physical attacks against flight hardware.

## Implemented Guarantees

### Strict Mission Schema

Mission files are validated with strict Pydantic models before policy evaluation or execution.

Supported actions currently include:

- Takeoff
- Hold
- Navigate to a location
- Return home
- Land

### Deterministic Policy Enforcement

Mission plans are evaluated by deterministic policy code rather than by the language model.

Current policy controls include:

- Maximum altitude
- Maximum distance from home
- Maximum per-action hold duration
- Maximum mission action count
- Maximum aggregate hold time
- Maximum aggregate horizontal travel
- Maximum total `goto` actions
- Valid action ordering and termination

A rejected policy decision prevents execution.

### CLI rejection ledger

In [Phase 4C](key-custody.md#supervised-in-process-simulation), the CLI logs local
refusals and the host logs its own decisions in its audit directory.
A lost response is an unknown outcome (exit 5) and creates no extra denial.
The in-process simulation also uses the MAVSDK-specific codes below.

After argument parsing, `nightjar validate` and `nightjar run` append one
`mission_rejected` event per refused request to `rejections.jsonl` in the
default audit directory. On Windows this is normally
`%LOCALAPPDATA%/nightjar/audit`. Elsewhere it is
`$XDG_STATE_HOME/nightjar/audit`, defaulting to `~/.local/state/nightjar/audit`.
Validation refusals are distinguishable from attempts to run a mission.

| Exit | Stable reason codes |
| --- | --- |
| 1 | `policy_violation` |
| 2 | `mission_load_error` |
| 3 | `authorization_load_error` |
| 4 | `admission_closed`, `executor_disabled`, `approval_invalid`, `approval_replay`, `nonce_store_error`, `unsupported_action`, `mavsdk_policy_rejected` |
| 6 | `home_unavailable` |
| 7 | `home_mismatch` |

Each line includes UTC time, event, mission ID, and details with command,
executor, reason code, message, exit code, and the canonical SHA-256 of the
submitted mission. ID and hash are null when loading fails. Only fixed summaries enter the ledger.
Policy parameters, action names and exception text stay out of its messages.
Console output retains diagnostic detail. Group by reason code, since message
text can change.

On local filesystems, cooperating Nightjar writers lock the adjacent
`rejections.jsonl.lock` file through the ledger flush and close. Leave this
file in place. After about one second of lock contention the writer reports
a logging failure and skips the entry. A crash can still leave a partial
line. The next append preserves that fragment on its own line. Inspection tools can skip damaged lines.
The integrity verifier fails at the first damaged line. This provides neither crash
durability nor protection against external writers.

Recording `mission_started` remains mandatory before movement. Once a gate
refuses a request, ledger writes are best effort. An ordinary logging failure
emits a minimal stderr warning when possible and preserves the refusal and
exit code. The ledger may be incomplete. A home refusal can
also have lifecycle evidence because the executor may already have started.
Execution failures (exit 5), standalone home snapshots, and direct Python
calls are outside this CLI ledger.

### Audit chain verification

Each mission file and the shared rejection ledger form independent chains.
Every new line retains the original timestamp, mission ID, event and details.
The `nightjar-audit-v1` format adds three fields.

| Field | Definition |
| --- | --- |
| `chain_version` | Literal `nightjar-audit-v1` |
| `previous_sha256` | Lowercase SHA-256 of the preceding stored line including its LF, or 64 zeroes for the first record |
| `record_sha256` | Lowercase SHA-256 of canonical JSON for all other fields, including the version and previous link |

The stored line uses Python JSON with sorted keys, default spacing, ASCII escaping,
finite numbers and one LF. Lines including LF are limited to 1 MiB to bound
reads of damaged files. Oversized tails trigger the existing audit failure behavior. Preserve bytes during transfer. The checkpoint
(`head`) is SHA-256 of the final stored line including LF. It differs from
`record_sha256`. Writers read only the tail under the per-file lock. A mission
writer fails immediately on contention, subject to the existing strict or
best-effort behavior. Appending never certifies earlier history.
Writers flush and close the file without calling `fsync`. Power loss can
discard recent entries, and process termination can leave a torn line.
A trusted checkpoint only covers records through its matching line. A
later direct edit fails the internal checks, but a recomputed or removed
suffix can pass against that earlier checkpoint.

Run `nightjar audit verify PATH` on a stable copy. Exit 0 means the chain is
internally consistent. Exit 1 indicates invalid content or a missing requested
checkpoint. Exit 2 indicates a read or usage error. Verification stops at the
first bad line. It never writes to the log or authorizes execution.

At collection time, retain the head with the expected file identity outside
the writer's control. Later, `--checkpoint HEX` requires that digest to occur
in the verified chain. Changes or deletions through that point will invalidate
the check. Later records have only internal consistency checks. Anyone with
write access can rebuild an unanchored chain, remove a suffix or append new
records. No signature, trusted clock, automatic external anchoring or guarantee
of complete event capture is provided.

Archive legacy files before enabling the new writer. If an old or damaged
file exists, the writer preserves its bytes and separates an unterminated
tail with LF. A mixed file still fails verification. Preserve the original
as evidence and start a new file with writers stopped. The acceptance
harness checks mission outcomes separately from this offline integrity check.

### Observatory offline verification

The Evidence Inspector keeps precomputed sample results separate from local imports.
Opening a file starts a new, unverified view. **Verify file** checks the full imported
v1 stream in file order, regardless of filters or pagination. The inspector uses
Web Crypto locally and does not save checkpoints. Legacy files remain viewable.
Use `nightjar audit verify PATH --checkpoint HEX` on the original file when Web
Crypto is unavailable or the inspector cannot import it. Browser import rules
include UTC timestamp syntax, numeric magnitude and complexity limits, an 8 MiB
file limit and a 5,000-record limit. Import rejection alone does not establish tampering.

The browser reproduces both Python JSON encodings, preserving distinctions such
as `5` and `5.0`. It checks the canonical record digest, exact stored representation
and previous-line link, hashing each physical line including its LF. Verification
stops at the first break. Remaining lines have no verdict.

An independently retained checkpoint can anchor the prefix ending at the matching
line. Later appends must still be internally consistent. A missing checkpoint is
reported separately from a broken chain. Copying the head from the file under
review cannot establish its prior history. Without a trusted checkpoint, suffix
truncation and complete rewrites can pass. These checks establish neither the
writer’s identity nor mission authorization.

### Canonical Hashing

Mission and policy objects are serialized canonically and hashed with SHA-256.

An approval therefore binds to one exact mission and one exact policy configuration. Changing either invalidates the approval.

### Ed25519 Approval Signatures

Signed approval payloads contain:

- Mission SHA-256
- Policy SHA-256
- Authorized executor
- Issuance time
- Expiration time
- One-time nonce

The executor requires only the public verification key. The private signing key can remain outside the executor trust domain.

### Ed25519 validation dependency

We chose PyNaCl's [libsodium point validator](https://doc.libsodium.org/advanced/point-arithmetic)
over a local blocklist. A list of small-order encodings only covers known
encodings. We also require curve membership, canonical encoding and main
subgroup membership so all callers use the same key acceptance rule.
This adds a native runtime dependency. Use the full libsodium build bundled
with PyNaCl 1.6.2 or later. Unpatched system libraries may accept mixed-order
points. Review the native dependency when updating the package.

Load the validator on use. Missing or minimal bindings cause key checks to
fail closed without a weaker fallback. Commands that do not check keys can
still load. If valid keys are unexpectedly rejected, check the installed
bindings before replacing any key.

### Executor Binding

An approval authorizes one named executor.

An approval created for the dry-run executor cannot authorize a different executor.

### Approval Expiration

Expired approvals, approvals issued too far in the future, and approvals with excessive lifetimes are rejected.

### One-Time Approval Consumption

Approval nonces are stored in SQLite using a unique primary-key constraint.

The database insertion acts as an atomic replay check. An approval can succeed once and is rejected on subsequent attempts by processes sharing the same nonce database.

### Restricted MAVSDK Executor

Nightjar includes a restricted MAVSDK/PX4 simulation executor.

The executor:

- connects only through the configured MAVSDK endpoint
- runs deterministic Nightjar policy before MAVSDK system creation
- currently supports only takeoff, hold, and land
- rejects `goto` and `return_home` before connecting to PX4
- waits for relative-altitude telemetry before completing takeoff
- waits for landing telemetry before completing land
- records action and mission lifecycle events in the audit log

The default simulation endpoint uses `127.0.0.1`.

The restricted MAVSDK executor was reachable through the historical v1 CLI via `--executor mavsdk`. Approval verification and nonce consumption occur inside the executor after capability and policy checks, so unsupported actions do not consume an approval.

## Verified Milestones

### Mission Validation

- Valid missions pass schema and policy checks.
- Unsafe missions are rejected before execution.
- A test mission requesting excessive distance was successfully blocked.

### PX4 Simulation

Manual simulator commands successfully:

- Armed the vehicle
- Took off
- Held altitude
- Landed
- Disarmed

### Restricted MAVSDK PX4 Simulation

The Nightjar MAVSDK executor successfully:

- Connected to PX4
- Armed the simulated vehicle
- Requested a 5 m takeoff
- Waited for relative-altitude telemetry before completing takeoff
- Began a ten-second hold only after the takeoff threshold was reached
- Issued landing
- Waited for landing confirmation
- Completed the audited mission lifecycle

A regression test also verifies that a takeoff which never reaches the required altitude times out, blocks subsequent actions, and records mission failure.

### Cryptographic Authorization

Automated tests verify rejection of:

- Modified missions
- Modified policies
- Incorrect executors
- Expired approvals
- Invalid signatures
- Malformed signatures

### Replay Protection

A live CLI test demonstrated:

1. A signed approval was verified and consumed.
2. The authorized dry-run executed.
3. Reusing the identical approval was rejected.
4. The replay attempt returned exit code 4.

## Historical v1 development snapshot

Current branch:

`enable-authorized-mavsdk-cli` (one commit ahead of `main`)

Latest verified implementation checkpoint:

`61f0028 Enable authorized MAVSDK simulation from the CLI`

Current automated test count:

`89 passing tests`

Latest validation:

- Full suite: 89 passing tests
- Ruff checks passing
- CI green on the branch
- Restricted MAVSDK executor previously verified against PX4 SIH simulation with telemetry-confirmed takeoff and landing
- Signed CLI path to the restricted MAVSDK executor is now wired (approval consumption inside the executor)

Primary milestone commits:

- `61f0028 Enable authorized MAVSDK simulation from the CLI`
- `8a15e01 Add bounded MAVSDK flight failure recovery`
- `451e3cb Make cancellation recovery tests portable to Python 3.10`
- `0a5b161 Confirm takeoff altitude before continuing`
- `1b6f8c1 Add restricted MAVSDK executor`
- `71aad27 Add optional MAVSDK flight dependency`
- `229a7e2 Evaluate aggregate budgets after mission actions`
- `568e423 Enforce aggregate mission budgets`
- `391e5d7 Add one-time signed approval enforcement`
- `29637e8 Add signed approval envelope verification`
- `7feebb2 Add canonical mission and policy hashing`

## Security Decisions

### Why the Planner Cannot Invoke MAVSDK Directly

A language model is probabilistic and may produce malformed, unsafe, ambiguous, or adversarial output.

Nightjar treats planner output as a proposal rather than a command. Only validated missions that pass deterministic policy and cryptographic authorization may reach an executor.

### Why Ed25519 Is Used Instead of HMAC

HMAC requires the approval issuer and executor to share the same secret.

Ed25519 separates those roles:

- The approval authority holds the private signing key.
- The executor holds only the public verification key.

Compromise of the executor does not automatically grant the ability to mint approvals.

### Why SQLite Is Used for Replay Protection

A read-then-write text ledger can contain a time-of-check-to-time-of-use race.

SQLite provides an atomic uniqueness constraint on the nonce, making the insertion itself the replay decision.

### Why Authorization Occurs Inside Nightjar Run

Verification and nonce consumption are part of the execution boundary.

Execution may begin only after the signed approval has been verified and atomically consumed.

## Known Limitations

- Replay protection currently applies only to processes sharing the same SQLite database.
- The nonce database is not replicated across executor hosts.
- Audit checkpoints require separate trusted storage. Automatic external anchoring remains open.
- The primary CLI admits supervised dry runs and in-process simulation. External PX4 dispatch is disabled, and [Decision 0001](decisions/0001-block-external-px4-transport.md) blocks the current proposal to add it.
- No production key-management or key-rotation process exists.
- Testing has used PX4 software simulation.
- No hardware-in-the-loop testing has occurred.
- No physical aircraft has been controlled by Nightjar.
- The architecture does not protect against a fully compromised executor operating system.
- `goto` and `return_home` are intentionally unsupported by the MAVSDK executor until their coordinate and behavioral semantics are defined.
- Current transition tests use synthetic telemetry. Historical PX4 results predate supervised admission.
- Phase 1 acceptance against live PX4 software simulation passed at `52d6a14` (tag `v1.0.0-sim`; see `docs/px4-acceptance.md`): signed completion, replay rejection, and recovery from an injected airborne failure. Trusted-home binding (`f59a7b8`), the rejection ledger, and chained audit records landed after that run and have not yet been re-accepted against live PX4.

### Failures after authorization

In-process simulation spends the approval before setup. A subsequent
refusal, audit error, lost response or failed execution cannot refund the
nonce. Inspect the host evidence and request a fresh review before retrying.

## Development Roadmap

The [1.5 release checklist](release-1.5.md) tracks current release gates.

**External PX4 transport: blocked.** [Decision 0001](decisions/0001-block-external-px4-transport.md)
records why unmodified PX4 cannot meet the strict stop rule, and which
capabilities remain supported. The external simulator release items stay open
and required. No redesign is scheduled or authorized.

Additional research backlog:

1. Separate structural schema limits from operational policy limits.
2. Introduce an audit-sink abstraction.
3. Automate external anchoring of audit checkpoints.
4. Revisit hardware-in-the-loop research outside the 1.5 scope.

Completed in this and prior milestones:

- Aggregate mission budgets
- Non-finite mission-value rejection
- Policy-controlled restricted MAVSDK executor
- Telemetry-confirmed takeoff and landing in PX4 simulation
- Bounded failure recovery after arming (telemetry-based disarm or landing, timeout, and cancellation handling)
- Audit writes that are strict before takeoff acceptance and best-effort afterward, so an audit failure cannot interrupt an airborne recovery
- Historical v1 CLI dispatch to the restricted MAVSDK executor (takeoff / hold / land) with approval consumption inside the executor
- Exact authorized `PolicyLimits` instance passed into the MAVSDK executor

Potential later work:

- Multiple trusted approvers
- Overlapping key rotation windows
- Executor configuration hashing
- Distributed replay protection
- Geofencing
- Vehicle identity binding
- Mission approval interfaces
- LLM planner integration
- Security telemetry and incident-response hooks

## Publication Review

Completed:

- [x] Git author metadata reviewed across all commits
- [x] Personal email excluded through GitHub noreply addressing
- [x] Sensitive filenames reviewed across repository history
- [x] Common secret patterns reviewed across repository history
- [x] No committed private or serialized signing keys found
- [x] No committed nonce databases or generated audit logs found
- [x] Infrastructure identifiers reviewed
- [x] Git remote absence verified before publication
- [x] Test suite passing
- [x] Ruff linting passing
- [x] Formatting checks passing

Remaining:

- [x] Review and strengthen `.gitignore`
- [x] Add a license
- [x] Add `SECURITY.md`
- [x] Add continuous-integration configuration
- [x] Perform a clean-clone installation test
- [x] Review README claims against implemented behavior
- [x] Merge the security-foundation branch
- [x] Tag and publish the first public release (`v0.1.1`)

## First public release

`v0.1.1: Secure Simulation Foundation`

The first public release established the simulator-first security foundation with deterministic policy enforcement, signed approvals, executor binding, expiration checks, and atomic replay protection.

The later `v1.0.0-sim` evidence is historical. The supervised local model uses synthetic telemetry. External dispatch is disabled.

The project still does not claim production readiness, hardware-in-the-loop validation, physical-flight validation, or protection against a fully compromised executor host.
