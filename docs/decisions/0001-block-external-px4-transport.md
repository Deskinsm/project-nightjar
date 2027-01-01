# Decision 0001: block the external PX4 transport

| | |
| --- | --- |
| **Status** | Takes effect when this record is merged to `main` |
| **Date** | 2027-01-01 |
| **Applies to** | Commanding an unmodified, separate PX4 `v1.18.0` process (`935addf`) from Nightjar |
| **Basis** | [Transport design](../px4-transport-design.md) and [feasibility assessment](../simulator-feasibility.md) |
| **Independent human review** | None recorded. This record does not replace it. |

## Decision

**The current external PX4 transport proposal is blocked.** It cannot meet
Nightjar's strict stop requirements, so it must not be implemented, evaluated or
enabled.

- The stop requirements stay exactly as they are.
- External dispatch stays disabled.
- The in-process model remains the only supported simulation.
- No modified simulator, redesign or simulator trial is authorized.

## Terms

These four events are often called "the command was accepted". They are
different, and evidence for one does not establish the next.

| Term | Meaning | Design point | What it does not show |
| --- | --- | --- | --- |
| **Command submission** | Nightjar hands the command to the transport and can no longer recall it | A, then B on receipt | That PX4 will act on it |
| **Binding acceptance** | PX4 will carry the transition out unless something else intervenes | C is the working candidate | That the new state is running |
| **Effective state** | The state PX4 is actually running | D | That the vehicle has responded |
| **Observable effect** | Independent evidence that the vehicle responded | E | That the command was authorized |

The letters refer to the
[points in the design](../px4-transport-design.md#where-a-command-can-be-accepted).
An acknowledgement or a returning client call is none of these.

- **Arm:** the source shows one clear candidate for binding acceptance, the
  point where PX4 sets its arming state.
- **Takeoff:** there is no single point. The moment PX4 records the intended
  mode is a cautious working definition.

Both come from reading source and are **untested**. The strict rule applies to
binding acceptance: none may occur for an old session after closure.

## Why a shorter delivery window cannot help

The requirement is a guarantee: after a stop closes admission, **no** old-session
command is accepted. A command sent to a separate process always takes some time
to be accepted. Call that time the window.

Now compare two runs:

| Step | Run 1, no stop | Run 2, stop inside the window |
| --- | --- | --- |
| 1 | Nightjar sends a command | Nightjar sends the same command |
| 2 | Nothing else happens | Nightjar closes admission |
| 3 | PX4 accepts the command | PX4 accepts the command, **after closure** |

PX4 receives the same message in both runs and knows nothing about the stop. It
has no basis to behave differently. Run 1 must succeed for the transport to be
useful, so run 2 must violate the rule.

The length of the window never appears in that argument. **Any window longer
than zero is enough.** Shortening it makes the violation rarer, not impossible.

| Suggestion | Why it does not establish the guarantee |
| --- | --- |
| Make delivery faster | A stop can still land inside a shorter window |
| Show a proven maximum delay | A limit says how late an acceptance can be. It does not prevent one after closure. |
| Run many trials with no violation | Trials can find a violation. They cannot show that none is possible. |
| Wait after the stop | The late acceptance has already happened |
| Send a cancel message | It can arrive after the acceptance, for the same reason |
| Hold the stop until the command settles | Breaks the rule that the stop path does not wait. A stalled simulator could leave the stop unconfirmed. |

The in-process model avoids the problem. Its transition and its stop check are
one memory update, so there is no window.

**Assumptions.** PX4 is a separate process, decides only from what it receives,
and takes some time to accept a command. The stop does not wait for PX4. If a
future design breaks one of these, this argument must be redone.

## What the evidence supports

| Conclusion | Basis | Tested? |
| --- | --- | --- |
| A shorter window cannot give the guarantee | Reasoning from the assumptions above | Not a test result |
| How PX4 `v1.18.0` handles arm, takeoff, modes and logging | Source reading at a pinned commit | **No** |
| How MAVSDK 3.17.2 resends commands | Source reading at a pinned commit | **No** |
| The in-process model enforces its stop, replay and recovery checks | Automated tests and the [model evidence](../release-1.5.md#reproduce-the-model-evidence) | **Yes**, for the model only |
| Signed completion, replay refusal and recovery with PX4 | [Historical runs](../px4-acceptance.md) for `v1.0.0-sim` | Yes, for that release only. They predate supervised stops. |
| PX4 `v1.18.0-beta1` flies on its own in the WSL2 lab | One development flight without Nightjar | Context only. Not acceptance evidence. |

**No test has shown a late acceptance in PX4 `v1.18.0`.** The block rests on
reasoning and source reading, not on an observed failure.

## What remains valuable and supported

None of these depends on the blocked transport. "Supported" means for
simulation-only research, within the limits in the linked documents.

| Capability | What it provides |
| --- | --- |
| Mission schema and deterministic policy | Strict limits on untrusted proposals, through `nightjar validate` |
| Loopback validation service | The same checks for local clients, with no way to approve or execute |
| [Key generation and human review](../key-custody.md#offline-human-approval) | Encrypted signing keys and explicit approval of an exact mission (POSIX) |
| [Key registry](../key-custody.md) | Enrollment, rotation, revocation and single-use approvals |
| [Supervised dry runs](../key-custody.md#supervised-dry-runs) | The full authorization path without a simulator (POSIX) |
| [In-process simulation](../key-custody.md#supervised-in-process-simulation) | Strict stop, replay and recovery behavior, deterministic and tested (POSIX) |
| [Audit chains and refusal ledger](../project-record.md#audit-chain-verification) | Tamper-evident records that can be checked offline |
| [Evidence verifier and migration rehearsal](../release-1.5.md#verify-a-bundle-offline) | Repeatable, offline review of model and upgrade evidence |
| Observatory, Evidence Inspector and Mission Replay | Offline explanations and log review |
| `tools/forensics` | Read-only summaries of refusal ledgers |

The [lab readiness check](../simulation-readiness.md) and external acceptance
criteria also stay in place. They have no transport to test today.

The central idea is independent of PX4: an untrusted planner proposes, policy and
a human authorize, and a supervisor can stop further action. The same analysis
applies to any separate process that Nightjar might command.

## Consequences

- The [external simulator boundary and PX4 acceptance items](../release-1.5.md#release-checklist)
  stay open and required. They **cannot be closed** with the current proposal.
- **Release 1.5 therefore cannot be published as currently scoped.** Changing
  that scope would be a separate proposal that needs independent human review.
  This record does not propose it.
- The other open questions in the design stay open. They are not resolved by
  the block.
- The feasibility assessment's redesign directions remain research ideas only.

## Reopening this decision

Reopening needs all of these:

1. A new proposal that keeps every existing stop requirement
2. A mechanism that prevents a late acceptance, not one that makes it rarer
3. A new feasibility assessment for that mechanism
4. Independent human review

Faster delivery, more trials or a newer PX4 release are not enough alone.
