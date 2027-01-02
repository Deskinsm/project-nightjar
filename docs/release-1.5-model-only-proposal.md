# Proposal: a model-only Nightjar 1.5 release

**Status: proposal for independent human review. Not adopted.**
Until a human approves it and a separate change adopts it, the
[current 1.5 checklist](release-1.5.md) governs in full.

This document closes no release gate. It changes no runtime behavior,
acceptance requirement or version. It authorizes no release and no external
dispatch.

## The request

Limit Nightjar 1.5 to what is built and tested today: policy checks, signed
approvals with an interactive review step, key custody, supervised dry runs, the
in-process model, audit integrity and offline evidence review.

**Why now.** The current checklist requires two results from an external PX4
simulator. [Decision 0001](decisions/0001-block-external-px4-transport.md)
blocks the only proposal for producing them. Release 1.5 cannot be published as
currently scoped.

**What the reviewer is being asked to accept.** This proposal would let 1.5
ship **without** external simulator evidence that the current checklist
requires. That is a real reduction in what the release proves. It is acceptable
only if the release also stops claiming anything about external simulators.

## Before and after

| Topic | Current 1.5 scope | Proposed model-only scope |
| --- | --- | --- |
| Policy, approval, key custody, dry runs, in-process model, audit and evidence review | Included | Included, unchanged |
| External PX4 control | Disabled, but acceptance evidence is **required** to publish | **Excluded.** No acceptance claim of any kind. |
| Physical hardware | Excluded | Excluded, stated in the release notes |
| `nightjar home snapshot` and the optional `flight` dependency | Included | **Removed or disabled before a candidate is chosen** |
| Synthetic home for the model | Included | Included, unchanged |
| External simulator boundary | Publication gate | Gate for any future external dispatch. Still open. |
| Supervised PX4 acceptance | Publication gate | Gate for any future external dispatch. Still open. |
| Independent human sign-off | Required | Required, and must also approve this scope |
| Migration evidence | Required | Required, unchanged |
| Validation service resource limits | Required | Required, unchanged |
| Final merged revision checks | Required, including external checks | Required. External checks do not apply because nothing external ships. |
| Check that the release matches its claims | Not a separate item | **New gate** |
| Check that exclusions are true in the package | Not a separate item | **New gate** |
| Can it be published today? | No | **No.** Every proposed gate is open. |

## Scope

### Included

| Capability | Limits |
| --- | --- |
| Mission schema and deterministic policy | Default limits defined in code |
| Loopback validation service | Cannot approve or execute. Its tests do not run in Windows CI. |
| Key generation and offline human approval | POSIX only |
| Key registry with rotation, revocation and single-use approvals | POSIX only for normal use |
| Supervised dry runs | POSIX only. Records actions without a model. |
| In-process simulation | POSIX only. Takeoff, hold and land only. |
| Audit chains, refusal ledger and offline verification | Best effort for refusals |
| Evidence verifier, migration rehearsal, Observatory tools and refusal ledger summaries | Run from a source checkout. Not in the installed package. |

### Excluded

- Any command to PX4, a flight controller or any external simulator
- Any telemetry connection to them, once the
  [prerequisite](#prerequisite-remove-the-external-telemetry-path) is met
- Physical aircraft, hardware-in-the-loop and bench testing, with or without
  propellers
- `goto` and `return_home` in the in-process model
- Production key management, and protection against a compromised host
- Distributed replay protection
- ATAK and planner integrations beyond read-only validation and parsing

### Prerequisite: remove the external telemetry path

**Recommended before any model-only candidate is chosen:** remove or disable
`nightjar home snapshot`, and remove the optional `flight` dependency, in a
separate reviewed change. This proposal does not make that change.

**Why.** The command uses MAVSDK to read a home position. It sends no mission
command, but today:

- `--system-address` accepts any MAVSDK address, not only loopback
- connecting starts MAVSDK's own traffic, including heartbeats
- no automated test covers the command

While it remains, a model-only release cannot say that it makes no external
connection.

**What the change must do**

- Remove the `flight` extra from the package metadata. Leaving it in place
  with the command disabled is not enough.
- If the command is disabled rather than removed, it must refuse before
  importing MAVSDK, connecting or writing a file, even when MAVSDK is
  installed separately.
- Add tests for the result and update the documents that mention either one.

**What it must preserve.** Synthetic home support stays: `simulation_home()`,
the home file format, the home binding in signed approvals and the live home
check in the model. None of these needs MAVSDK.

**Consequence to disclose.** The synthetic home would become the only home
source Nightjar supplies. Its file is labelled `telemetry` because the signed
approval format requires that value. The label does not mean that a vehicle
supplied it.

## What the release could claim

Each claim is limited to the stated wording and evidence. "Tested" means
automated tests and synthetic evidence. It does not mean independent review.

| # | Supported claim | Evidence | The release must not say |
| --- | --- | --- | --- |
| C1 | Missions outside the schema or coded limits are refused before execution | `test_models.py`, `test_policy.py`, `test_planner.py` | That every permitted mission is safe or wanted |
| C2 | A supervised run requires a valid signature from the enrolled, active signing key, bound to the exact mission, policy, home, executor and installation | `test_registry_approval.py`, `test_supervised_run.py`, `test_cli_mavsdk.py` | That the signature proves a human took part |
| C2a | The supported `nightjar approve` workflow shows the review on a terminal and signs only after the exact reply `APPROVE` | `approve.py`, `test_approve.py`. The real prompt is **not yet tested**, as explained below. | That the host can tell whether this workflow was used, or that the reviewer understood the mission |
| C3 | Within one intact registry, an approval is accepted at most once, including across key rotation | `test_registry_approval.py`, replay scenario | That replay is prevented after a database rollback or across installations |
| C4 | A revoked or retired key cannot authorize a new reservation | `test_key_registry.py`, `test_registry_approval.py`, revoked-key scenario | That a stolen active key is harmless before revocation |
| C5 | After a stop closes admission, no further gated **model** transition is accepted | `test_supervisor.py`, `test_cli_mavsdk.py`, stop scenario | Anything about PX4 or another process |
| C6 | In the tested cases, a responsive supervisor closes local admission within two seconds | `test_supervisor.py`, stop scenario | A worst-case or real-time guarantee |
| C7 | Model recovery does not need the registry or an open session, and a failed recovery is not reported as success | `test_cli_mavsdk.py`, recovery scenario | That a real vehicle would land |
| C8 | Changes to a retained audit file are detected up to an independently kept checkpoint | `test_audit_chain.py`, `test_observatory_parity.py` | That logs are complete, or that truncation is detected without a checkpoint |
| C9 | Dry-run and model approvals cannot be exchanged, and older approvals are refused | `test_registry_approval.py`, `test_supervised_run.py`, wrong-executor scenario | That a future executor would be safe by default |
| C10 | The validation service enforces its request, connection and time limits, and cannot approve or execute | `test_service.py` | That it resists denial of service by local clients |
| C11 | The installed package has no supported path that commands or connects to an external vehicle or simulator. **Not true today.** It depends on the prerequisite above. | Gate M5 | This claim in any form before M5 passes |

### A valid signature is not proof of a human

C2 and C2a are separate claims and must stay separate in the release notes.

**What the host verifies (C2).** The host checks that the enrolled key signed
these exact bytes. It cannot see who or what used the key. Any program holding
the unlocked key can produce an equally valid approval. The repository's own
[acceptance tool](../scripts/model_acceptance.py) does this with disposable
keys and no prompt.

**What the workflow adds (C2a).** Human confirmation is a property of the
supported interactive workflow, not of the signature. `nightjar approve`
requires a terminal and the key passphrase, displays the review, and cancels on
any reply other than `APPROVE`. The approval records none of this. A program
that controls a terminal and has the passphrase can also supply the reply.

**What connects them.** Human approval depends on custody: a person must be the
only one able to unlock the key, and must use the supported workflow. That is
an operating requirement that Nightjar cannot enforce or verify.

**Evidence gap.** The automated tests replace the terminal prompt with a
stand-in. They cover what happens after a yes or no, not the prompt itself.
Gate M4 requires evidence for the real prompt before C2a is published.

### Required wording

The release notes, README and package description must say
that this is simulation-only research, that the model is not PX4 and has no
physics, and that external PX4 acceptance is unresolved. Historical
`v1.0.0-sim` results apply only to that release and must not support 1.5.

The executor name `mavsdk-sim` and the package description, "natural-language
mission control for drones", could suggest more than this. The name is part of
the signed approval and stays unchanged, so the notes must explain it. The
description should be corrected with the version change.

## Proposed model-only release gates

All are **open**. Each keeps the evidence rules in the
[current checklist](release-1.5.md#release-checklist): record the commit,
reviewer, date, result and evidence link, and leave missing evidence open.

| Gate | Requirement | Compared with today |
| --- | --- | --- |
| **M1. Independent human sign-off** | Everything in the current item, including every [open review gap](release-1.5.md#open-review-gaps) and all later changes. The reviewer must also approve this scope and its claims. | Kept and extended |
| **M2. Migration evidence** | The current [migration evidence](release-1.5.md#migration-evidence) and upgrade rehearsal, with archive verification | Kept |
| **M3. Validation service limits** | The current item in full. An accepted risk cannot close it. | Kept |
| **M4. Claims check** | A human compares the release notes, README, package description and documents with C1 to C11, including C2a. Anything beyond them is removed. C2a also needs a test of the real terminal prompt, covering `APPROVE`, cancellation and a wrong reply. | New |
| **M5. Exclusion check** | The [prerequisite](#prerequisite-remove-the-external-telemetry-path) is merged, and every [M5 check](#m5-checks) passes on the candidate and its installed package. | New |
| **M6. Final candidate** | After the version change, rerun every check on the exact merged commit: full tests, Node tests, lint, both model transports, migration and offline verification. Check the built package, tag and attachments, including the [release designation](#release-designation). Any later change repeats them. | Kept, without external checks |

AI reviews do not satisfy M1 or M4.

### M5 checks

Build the package from the candidate commit. Install that file in a new
environment, outside the source checkout, and record its SHA-256. Checking the
source alone is not enough.

**In the installed package**

1. The metadata lists no `flight` extra and no MAVSDK dependency, and MAVSDK
   is not installed.
2. `nightjar home snapshot` is absent or refuses. It opens no connection and
   writes no file. Repeat this with MAVSDK installed separately.
3. No installed module imports the MAVSDK SDK or opens a connection to a vehicle
   or simulator. The loopback validation service and the local host socket are
   the only expected network interfaces.
4. Only `dry-run` and `mavsdk-sim` can be provisioned, signed or reserved. The
   old `mavsdk` name remains readable for archives only.
5. Synthetic home still works without MAVSDK: `simulation_home()` returns the
   fixed position, and a signed model run using it completes.

**In the source checkout**

6. The retired launchers, which are not in the package, exit 4.

Any failure keeps M5 open. Disclosure does not replace a check.

## Release designation

| Item | Proposed value | Status |
| --- | --- | --- |
| Milestone | Nightjar 1.5 | Proposed |
| GitHub release and tag | `v1.5.0-model` | Proposed. Not created. |
| Package version | Unchanged at `0.1.1` | Set later, in a separate reviewed change |

- **The suffix is part of the meaning.** Use the full designation in the release
  title and notes. Any future release with external simulator support needs a
  different one.
- **The package version cannot match the tag exactly.** `1.5.0-model` is not a
  valid Python package version. `1.5.0` is the natural candidate. The approved
  release record must list both values so M6 can check each.
- **Some tools treat the suffix as a pre-release** and sort it before `1.5.0`.
- **It is not broader than `v1.0.0-sim`.** That earlier release reported PX4
  simulation results and this one would not. The notes must say so.

## External simulator criteria stay separate

These apply to any **future** external dispatch. Model-only gates cannot satisfy,
replace or weaken them.

| | Model-only release | Future external simulator |
| --- | --- | --- |
| Question answered | Do Nightjar's own controls work in its own process? | Do they still hold when another process acts on commands? |
| Criteria | M1 to M6 above | [simulator-boundary.md](simulator-boundary.md), [lab isolation](simulation-readiness.md) and the [design criteria](px4-transport-design.md#acceptance-criteria) |
| Evidence | Tests and synthetic model bundles | Independent simulator traces on an isolated host |
| Status | Open | **Open and blocked** by Decision 0001 |
| Passing allows | Publishing a model-only release | Consideration of external dispatch, after separate human authorization |

**External PX4 acceptance remains unresolved.** Unmodified PX4 cannot meet the
strict stop rule, and no alternative is approved. Publishing a model-only
release would not change that, reopen Decision 0001 or make external work more
likely to be approved. Both external items would move to a standing checklist
for external dispatch, **word for word and still open**.

## If the proposal is approved

1. An independent human records approval of this scope.
2. A separate change moves the two external items and adds M4 and M5 to the
   release checklist.
3. A separate change completes the
   [prerequisite](#prerequisite-remove-the-external-telemetry-path).
4. A separate change sets the version and corrects the description.
5. M1 to M6 are completed on the final commit.

**If it is rejected,** the current checklist stays in force and 1.5 stays on
hold.

## Questions for the human reviewer

1. Is it acceptable to publish 1.5 without external simulator evidence, given
   the exclusions and claims above?
2. Is any claim from C1 to C11 broader than its evidence?
3. Is the recommended prerequisite approved, and should the command be removed or
   disabled?
4. Is `v1.5.0-model` clear enough, given that `v1.0.0-sim` reported PX4 results
   and this release would not?
