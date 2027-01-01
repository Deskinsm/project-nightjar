# Proposal: a model-only Nightjar 1.5 release

**Status: proposal for independent human review. Not adopted.**
Until a human approves it and a separate change adopts it, the
[current 1.5 checklist](release-1.5.md) governs in full.

This document closes no release gate. It changes no runtime behavior,
acceptance requirement or version. It authorizes no release and no external
dispatch.

## The request

Limit Nightjar 1.5 to what is built and tested today: policy checks, signed
human approval, key custody, supervised dry runs, the in-process model, audit
integrity and offline evidence review.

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
- Physical aircraft, hardware-in-the-loop and bench testing, with or without
  propellers
- `goto` and `return_home` in the in-process model
- Production key management, and protection against a compromised host
- Distributed replay protection
- ATAK and planner integrations beyond read-only validation and parsing

### One conflict to resolve first

**The package can still connect to a vehicle.** `nightjar home snapshot` uses
the optional MAVSDK dependency to read a home position. It sends no mission
command, but:

- `--system-address` accepts any MAVSDK address, not only loopback
- connecting starts MAVSDK's own traffic, including heartbeats
- no automated test covers this command
- the model does not need it, because it supplies its own synthetic home

"Nightjar does not command external systems" would be accurate. "Nightjar does
not connect to external systems" would be **false**.

**Recommendation:** remove or disable this command and its `flight` dependency
in a separate reviewed change before choosing a release candidate. The
alternative is to keep it and disclose it clearly. This proposal changes neither.

## What the release could claim

Each claim is limited to the stated wording and evidence. "Tested" means
automated tests and synthetic evidence. It does not mean independent review.

| # | Supported claim | Evidence | The release must not say |
| --- | --- | --- | --- |
| C1 | Missions outside the schema or coded limits are refused before execution | `test_models.py`, `test_policy.py`, `test_planner.py` | That every permitted mission is safe or wanted |
| C2 | A supervised run requires a human-signed approval bound to the exact mission, policy, home, executor and installation | `test_approve.py`, `test_registry_approval.py` | That the reviewer understood the mission |
| C3 | Within one intact registry, an approval is accepted at most once, including across key rotation | `test_registry_approval.py`, replay scenario | That replay is prevented after a database rollback or across installations |
| C4 | A revoked or retired key cannot authorize a new reservation | `test_key_registry.py`, `test_registry_approval.py`, revoked-key scenario | That a stolen active key is harmless before revocation |
| C5 | After a stop closes admission, no further gated **model** transition is accepted | `test_supervisor.py`, `test_cli_mavsdk.py`, stop scenario | Anything about PX4 or another process |
| C6 | In the tested cases, a responsive supervisor closes local admission within two seconds | `test_supervisor.py`, stop scenario | A worst-case or real-time guarantee |
| C7 | Model recovery does not need the registry or an open session, and a failed recovery is not reported as success | `test_cli_mavsdk.py`, recovery scenario | That a real vehicle would land |
| C8 | Changes to a retained audit file are detected up to an independently kept checkpoint | `test_audit_chain.py`, `test_observatory_parity.py` | That logs are complete, or that truncation is detected without a checkpoint |
| C9 | Dry-run and model approvals cannot be exchanged, and older approvals are refused | `test_registry_approval.py`, `test_supervised_run.py`, wrong-executor scenario | That a future executor would be safe by default |
| C10 | The validation service enforces its request, connection and time limits, and cannot approve or execute | `test_service.py` | That it resists denial of service by local clients |
| C11 | The release contains no supported path that commands an external system | Exclusion gate below | That it makes no external connection, unless the conflict above is resolved |

**Required wording.** The release notes, README and package description must say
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
| **M4. Claims check** | A human compares the release notes, README, package description and documents with C1 to C11. Anything beyond them is removed. | New |
| **M5. Exclusion check** | On the candidate: the retired launchers exit 4, only `dry-run` and `mavsdk-sim` can be provisioned, signed or reserved (the old `mavsdk` name stays readable for archives only), the built package contains no external command path, and the home snapshot conflict is resolved or disclosed. | New |
| **M6. Final candidate** | After the version change, rerun every check on the exact merged commit: full tests, Node tests, lint, both model transports, migration and offline verification. Check the built package, tag and attachments. Any later change repeats them. | Kept, without external checks |

AI reviews do not satisfy M1 or M4.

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
3. A separate change resolves the home snapshot conflict.
4. A separate change sets the version and corrects the description.
5. M1 to M6 are completed on the final commit.

**If it is rejected,** the current checklist stays in force and 1.5 stays on
hold.

## Questions for the human reviewer

1. Is it acceptable to publish 1.5 without external simulator evidence, given
   the exclusions and claims above?
2. Is any claim from C1 to C11 broader than its evidence?
3. Should `nightjar home snapshot` be removed, or kept and disclosed?
4. Is "1.5" the right version? The earlier `v1.0.0-sim` release reported PX4
   simulation results and this one would not. A reader could take the higher
   number as broader proof.
