# Supervised PX4 simulation transport: architecture and acceptance design

**Status: blocked. Nothing described here is implemented.**
[Decision 0001](decisions/0001-block-external-px4-transport.md) records that this proposal
cannot meet the strict stop requirements with unmodified PX4. The design is kept
for reference.

External dispatch stays disabled. This document changes no authorization
behavior, isolation rule, acceptance requirement or package version. It
authorizes neither an [isolated evaluation](#evaluation-and-release-are-separate-decisions)
nor release-enabled dispatch. If it
conflicts with [simulator-boundary.md](simulator-boundary.md) or
[simulation-readiness.md](simulation-readiness.md), those documents win.

| Item | Value |
| --- | --- |
| Nightjar baseline | `d9598fb28b27dcf2ae3d697b965c65ea60e1945f` |
| Simulator for acceptance planning | PX4 `v1.18.0`, commit `935addf1d6bec6e955b155494a52e7eb4b750eb3`, SIH quadrotor, software build only |
| Client library examined | MAVSDK 3.17.2, commit `9e3ca17faa84aa868caea10a3bbdab7e53810ced` |
| Rehearsal environment | PX4 `v1.18.0-beta1` on WSL2, unchanged. Its results do not count here. |

The PX4 and MAVSDK statements below come from reading source at those
commits. **None has been tested.** Each needs confirmation by test before any
acceptance claim relies on it. [Source references](#source-references) lists the files.

## Summary

The in-process model commits a transition and checks the stop gate in one
memory update. An external simulator cannot do that. Once a command leaves
Nightjar it cannot be recalled, and PX4 acts on it later.

Three findings shape the design:

1. **The stock MAVSDK action calls do not meet the current ordering rule.**
   An unanswered command is sent up to four times over about two seconds.
   Nightjar cannot cancel the repeats or recheck authorization before them.
2. **A late takeoff could override a landing.** Arm and takeoff repeats are not
   ordered against a recovery command with a different command ID.
3. **Without modifying PX4, no option examined guarantees that nothing is
   accepted after a stop.** A command already in flight can still reach PX4
   after admission closes. This is the main open question,
   [Q1](#outstanding-questions).

The exact point where PX4 irreversibly accepts a transition is also
**unproven**, [Q10](#outstanding-questions).

**Outcome:** the later [feasibility assessment](simulator-feasibility.md) found no
answer to Q1 with unmodified PX4. Do not start implementation. Options B and D
together remove other problems, but they do not answer Q1.

## Architecture

```mermaid
flowchart TB
    subgraph U[Untrusted]
        P[Planner proposal]
        E[Approval envelope]
    end
    subgraph H[Trusted Nightjar host account]
        A[Policy, signature and registry checks]
        N[(Nonce registry)]
        G{Supervisor gate<br/>session, stop, deadline}
        T[Proposed transport<br/>sole command sender]
        R[Recovery path]
        L[(Audit and rejection logs)]
    end
    subgraph X[Isolated software simulator]
        M[MAVLink receiver]
        Q[Command queue, depth 8]
        C[Commander<br/>intended, then effective state]
        V[Simulated vehicle]
    end
    subgraph O[Independent observation]
        K[Passive packet capture]
        Z[PX4 log]
    end
    S[Administrator stop] --> G
    P --> A
    E --> A
    A <--> N
    A --> G
    G -->|One gated transition| T
    R -->|Land or disarm, not gated| T
    T -->|Leaves Nightjar control| M
    M --> Q --> C --> V
    C -.->|Unauthenticated ack and telemetry| T
    A --> L
    T --> L
    T -.-> K
    C -.-> Z
```

Solid arrows carry requests or commands. Dotted arrows carry observations.
The transport, its recovery path and both observers do not exist today.

### Where a command can be accepted

```mermaid
sequenceDiagram
    participant S as Stop
    participant G as Supervisor gate
    participant T as Transport
    participant M as PX4 receiver
    participant C as PX4 Commander
    G->>T: Gate passes
    T->>M: A. Bytes sent
    S->>G: Stop
    G-->>S: Admission closed
    Note over M,C: Already in flight. Cannot be recalled.
    M->>C: B. Received and queued
    C->>C: C. Intended state changes
    C-->>T: Acknowledgement
    C->>C: D. Effective state changes
    Note over C: E. Effect observed
```

| Point | Meaning | Clock |
| --- | --- | --- |
| A. Sent | Nightjar can no longer recall the command | Host |
| B. Received | PX4 decodes the message and timestamps it | Simulator |
| C. Intended state | Commander records the requested flight mode, or changes the arming state | Simulator |
| D. Effective state | The mode PX4 is actually running (`nav_state`), or the published armed output | Simulator |
| E. Observed effect | Independent evidence that the vehicle responded, such as leaving the ground | Simulator |

An acknowledgement is not one of these points. It proves neither D nor E.
[Decision 0001](decisions/0001-block-external-px4-transport.md#terms) defines command
submission, binding acceptance, effective state and observable effect in these
terms.

**C, D and E are different events.** For a takeoff, reading the source shows:

- The command changes the **intended** mode and PX4 acknowledges it at once.
- PX4 works out the **effective** mode at the start of a later Commander pass.
  The failsafe logic can choose a different mode from the one intended.
- The vehicle leaves the ground later, if at all.

So an accepted takeoff command does not show that takeoff mode is running or
that the vehicle is airborne. Arming differs: Commander changes the arming
state while handling the command, then publishes the armed output.

### The acceptance point is unproven

[simulator-boundary.md](simulator-boundary.md#what-an-external-run-must-demonstrate)
requires the exact point of irreversible acceptance to be documented before any
external run. **This document does not establish it.** C and D are candidates
only. The answer may differ between arm and takeoff. This is
[Q10](#outstanding-questions).

Q10 must be answered before any transport exists, so the answer cannot depend
on a Nightjar trial. It needs a reviewed argument from the PX4 source, supported
by standalone tests of the unmodified simulator with no Nightjar connection.
Those tests need their own approval. An isolated evaluation must later confirm
the answer.

Until Q10 is settled, use these conservative rules to judge an old-session
command against a stop. They can fail a trial. They cannot support a pass:

| Evidence | Result |
| --- | --- |
| C and D both clearly before closure | Provisionally accepted before closure. E may follow later. |
| Complete records show neither C nor D for the declared observation interval | Provisionally not accepted |
| C or D clearly after closure | **Trial fails** |
| Any order that is missing or [ambiguous](#ordering-events) | **Trial does not pass** |

How closely the PX4 log can place C depends on the transition:

- **Arm:** PX4 reads its clock into `armed_time` immediately before it sets the
  arming state, and logs the value in `vehicle_status`. Treat it as an interval
  with a declared uncertainty, like any other timestamp.
- **Takeoff:** C has no timestamp of its own. It can only be placed between the
  logged command receipt and its acknowledgement. An evaluation must use that
  whole span.

## Trust boundaries

| Boundary | Trusted for | Not trusted for |
| --- | --- | --- |
| Proposal and approval into the host | Nothing until verified | Identity, policy or executor choice |
| Host account | Policy, registry, gate and sole command ownership | Defending against its own compromise |
| Transport to simulator | Nothing by itself | Delivery, order, single delivery or sender identity |
| Simulator to host | Reporting state, which must be cross-checked | Proving authorization or its own identity |
| Observers | Recording only | Sending any message or deciding admission |

Properties of the external side that the design must handle:

- **Commands are not authenticated by default.** PX4 accepts unsigned MAVLink
  unless a signing key is configured. Its UDP links bind to all interfaces.
- **There are several ways in.** The SIH startup script opens five MAVLink
  links. The PX4 console can also issue commands.
- **MAVSDK adds another entry point.** `mavsdk_server` is a separate process
  that listens on all interfaces without authentication.

Isolation therefore has to enforce sole command ownership. Nightjar cannot
enforce it over the protocol. The simulator log must also show that every
command came from the expected sender.

## Separate authorization identity

External simulation needs its own signed executor name and matching
installation purpose. This document uses the working name `px4-sitl`.

1. Provision a **fresh** installation, key, administrator pin and socket for
   the new purpose. Never relabel or migrate an existing registry.
2. Reject `dry-run`, `mavsdk-sim`, archived `mavsdk` and legacy v1 approvals
   **before** reservation, so that no nonce is spent.
3. Reject `px4-sitl` approvals on every existing host.
4. Never reuse the name `mavsdk`. It is archive-only.
5. Require explicit human review text saying that the approval commands an
   external software simulator.

**Existing code would not fail closed for a new name.** Several checks single
out `mavsdk-sim` and treat every other name like a dry run:

| Location | Effect on an unlisted executor |
| --- | --- |
| `registry_approval.py`, `_reserve` | No minimum remaining lifetime |
| `supervised_run.py`, `AdmissionHost._reserve` | 330-second cap instead of 100 seconds |
| `supervised_run.py`, `listener` | Would use the dry-run socket |
| `approve.py`, review and lifetime checks | Dry-run lifetime rules, no check for unsupported actions and no simulator warning |

The typed executor and purpose lists currently block unknown names. Adding a
name to those lists without changing these checks would remove that protection.
An implementation must use a complete per-executor table that refuses any name
without an entry.

### Future requirement: bind the simulator build and configuration

An approval for external simulation **must** bind the exact simulator that the
reviewer approved. Current v2 approvals do not, so they must never authorize
this executor. At a minimum, bind:

- the SHA-256 of the simulator executable
- the PX4 release and source commit
- the vehicle model
- a digest of the full launch configuration: startup scripts, parameters,
  environment and logging settings
- the fixed loopback endpoint

The host must compute these values itself and refuse any mismatch **before
reservation**. A simulator restart or configuration change ends the session.
The binding records what was approved. It does not prove what a compromised
host actually ran.

This needs a new approval format, designed and reviewed separately. The v2
format and its signed bytes stay unchanged. The exact fields and encoding are
[Q6](#outstanding-questions).

## Authorization lifecycle and replay protection

| Step | Requirement |
| --- | --- |
| 1. Before signing | Read home from the simulator. Never accept it from a client. |
| 2. Before reservation | Check policy, supported actions, executor, purpose, pin, key, signature and the simulator binding. |
| 3. Reservation | Spend the nonce once in the registry. It is never refunded. |
| 4. Before each gated transition | Recheck the reservation, session, purpose, stop state and both deadlines. |
| 5. After arming | Read home again before takeoff. PX4 can set a new home when it arms. |
| 6. After the last gated transition | Hold, landing and recovery need no further authorization. |

The nonce protects one approval. It does not stop a command from being
delivered twice. Replay protection needs four layers:

| Layer | Risk | Requirement | Today |
| --- | --- | --- | --- |
| Approval | Same envelope submitted again | One committed nonce | Exists |
| Transition | Arm or takeoff handed off twice | At most one handoff of each per reservation, with a durable intent record before sending | In memory only. One record covers arm and takeoff together. |
| Wire | One handoff sent or delivered more than once | No automatic resend of a gated command | **Not met** by stock MAVSDK |
| Session | An old command reaches a new session or a restarted simulator | Old senders and endpoints cannot reach the new instance | Not designed |

MAVLink acknowledgements identify the command type, not the request. MAVSDK
matches them the same way. Arm and disarm share a command ID, so a late reply
to an arm could be credited to a later disarm. **An acknowledgement alone must
never confirm a transition or a recovery.**

After a host restart, never resume a stored reservation. Treat any transition
with an intent record and no confirmed outcome as ambiguous.

## Transport options

| Option | Benefit | Problem |
| --- | --- | --- |
| A. Stock MAVSDK action calls | Existing, familiar API | Up to four sends per command. No setting for the retry count or call to cancel a pending command was found. Cancelling the Python call does not stop the repeats. Setting takeoff height writes an autopilot parameter. |
| B. Single-send transport owned by the supervisor | One gated handoff is one send. No hidden retries. | New security-sensitive code. A lost command becomes an ambiguous outcome. A stalled simulator can still accept it late, so it does not answer Q1. |
| C. Session check inside the simulator | Could refuse old work inside PX4, once Q10 identifies where | Requires a modified PX4, which is then no longer the reviewed release |
| D. Fresh simulator for every session | An old command has no live instance to reach after re-enable or restart | Does not cover a command in flight when the stop arrives. Teardown must not interrupt recovery or destroy evidence. |

**Option A should be rejected for arm and takeoff.** The current
[ordering rule](key-custody.md#stop-and-command-ordering-phase-4) says no
command may be queued downstream for later unchecked delivery.

**B with D is the best starting point, not a solution.** It removes repeats and
separates sessions. It leaves Q1 and Q10 open. Writing a parameter to set takeoff height also
conflicts with the [prohibited capabilities](safety-policy.md#prohibited-capabilities),
so any option needs an answer to [Q5](#outstanding-questions).

## Emergency stop

Here, **stop closes admission. It does not cut motors, land the vehicle or
recall a sent command.** The three existing reports stay separate:

1. Admission closed, within the existing two-second target
2. Durable stop recorded
3. Key revocation committed, which is a separate operation

**The requirement is strict: no old-session command may be accepted after
closure.** One such acceptance is a violation, however brief, expected or
harmless it appears.

An external transport needs a fourth report: **downstream inactive.** It means
evidence shows that no earlier gated command is still waiting or being resent.
A settling period can support that evidence. It has limits:

- It **cannot excuse** an acceptance that happened after closure, including one
  inside the settling period.
- It must never move the recorded closure time. Delaying closure until work
  settles would also break the two-second stop target.
- A timeout alone does not establish it. Until it is established, the host
  stays closed and refuses re-enablement.

| Stop arrives | Required result |
| --- | --- |
| Before the gate passes | Nothing is sent |
| After the gate passes, before acceptance | Must not be accepted after closure. **No mechanism found, Q1.** |
| After arm may have been accepted, before takeoff is sent | Takeoff is never sent. Protected recovery disarms. |
| After takeoff may have been accepted | No recall. The existing plan or recovery must still land the vehicle. |
| During recovery | Recovery continues |

### Ordering guarantees that are missing

- **In-flight acceptance.** The boundary document requires no old-session
  acceptance after closure. A command sent just before closure can be accepted
  just after it. If PX4 is stalled, that delay has no proven upper bound.
- **Recovery overtaken by a repeat.** With option A, a repeated takeoff can be
  sent after a landing command. Reading the source, PX4 would treat it as a new
  mode request.
- **Recovery held back.** With option A, MAVSDK waits for an unanswered arm to
  finish before it sends a disarm, because both share a command ID.
- **Silent loss.** PX4's command queue holds eight entries shared by all
  senders. Overflow is only reported in its console output.
- **Stop during a hold.** The current executor does not shorten a hold when a
  stop arrives. The vehicle finishes the hold and then lands. Whether an
  external stop should land early is [Q3](#outstanding-questions).

## Failures and ambiguous outcomes

Every gated transition ends in one of these states:

| State | Evidence | Next step |
| --- | --- | --- |
| Not sent | Intent recorded and the sender confirms it wrote nothing | Refuse. Nonce stays spent. |
| **Ambiguous** | Sent, or possibly sent, without a confirmed effect | Recover, report exit 5, never resend |
| Confirmed | Effective state (D) and the expected effect (E) are both observed | Continue |
| Contradictory | Acknowledgement and simulator state disagree | Treat as ambiguous |

| Failure | Required behavior |
| --- | --- |
| Acknowledgement lost or late | Check simulator state. Never resend a gated command. |
| Arm outcome unknown | Never send takeoff. Assume the vehicle may be armed and recover. |
| Takeoff outcome unknown | Assume the vehicle may be airborne. Land and confirm. |
| Registry or audit storage fails after a transition | Recovery proceeds without either |
| Telemetry lost | State is unknown. No success or landing claim. |
| Client disconnects | The host finishes or recovers. The client reports an uncertain result. |
| Simulator exits or restarts | End the session. Never continue against the new instance. |
| Host dies | See below |

**Recovery rules.** Recovery needs no key, registry, approval or open session.
It is bounded, survives cancellation and keeps the original error. It reports
success only when independent simulator state shows the vehicle landed and
disarmed. The current code's `disarm_accepted` result is not enough externally.
Whether recovery commands may be resent is [Q4](#outstanding-questions).

**Host death has no recovery today.** Recovery runs inside the host process.
PX4's ground-station link-loss action is disabled by default, so the simulated
vehicle may keep hovering. An external watchdog would be a second command
sender, which conflicts with sole ownership. This is
[Q2](#outstanding-questions).

## Timing

No limit in this section is approved. **An undeclared limit or an unknown queue
lifetime keeps the gate open.**

Values found in the source:

| Behavior | Value | Clock |
| --- | --- | --- |
| Nightjar admission closure target | 2 s | Host |
| Nightjar window for gated transitions | 100 s, and never past approval expiry | Host |
| MAVSDK resend interval and count | 0.5 s, 3 resends. Final timeout about 2 s after the first send. | Host |
| PX4 Commander idle interval | 10 ms | Simulator |
| PX4 disarm if takeoff does not follow arming | 11 s by default: 1 s spool-up (`COM_SPOOLUP_TIME`) plus 10 s (`COM_DISARM_PRFLT`) | Simulator |

**Host and simulator time are different clocks.** The default SIH build
advances PX4's clock itself. It can run slower than real time, faster, or stop.
A host-side deadline does not bound simulator time.

| Limit to declare before any trial | Evidence needed |
| --- | --- |
| Gate decision to bytes sent (A) | Host timestamps under load |
| Bytes sent to intended state (A to C) and effective state (A to D) | Capture and simulator log on a correlated timeline, including a stalled simulator |
| Stop request to admission closed | Existing test, repeated with the transport under load |
| Admission closed to downstream inactive | An argument covering every buffer, queue and resend, plus trials. Supporting evidence only. |
| Durable stop publication | Trials with a busy and a failed registry |
| Recovery to confirmed landed and disarmed | Trials for each failure case |
| Observation after stop or restart | Longer than the longest justified queue or resend lifetime |
| Clock offset, drift and error | Measured before, during and after each trial |

Trials can disprove a limit. They cannot prove a worst case, so each limit also
needs a reviewed argument from the transport's design.

### Ordering events

Treat every timestamp as an interval, not an instant. Its width covers clock
offset, drift, resolution and any gap in what was observed.

| Intervals for events X and Y | Order |
| --- | --- |
| X ends strictly before Y starts | X came first |
| They overlap | **Ambiguous** |
| They touch at a single value | **Ambiguous** |
| Either interval is missing or has no known bound | **Ambiguous** |

An ambiguous order never passes a trial that depends on it. Do not narrow an
interval after seeing the result, and do not use midpoints to choose an order.

## Independent observation

Nightjar's own logs cannot confirm Nightjar's claims. A trial needs:

| Observer | Shows | Weakness |
| --- | --- | --- |
| Passive capture of the simulator link | Every message sent, repeats and timing | Does not show acceptance |
| PX4 log (`vehicle_command`, `vehicle_command_ack`, `vehicle_status`, `actuator_armed`, `vehicle_land_detected`) | Receipt, sender, result, intended and effective mode, arming and landing on one clock | Produced by the system under test. Can drop data. Timestamps point C for an arm, but not for a takeoff. |
| Nightjar host records | Gate, stop, reservation and recovery times | Not independent |

- **Observers send nothing.** That includes heartbeats, which could change
  PX4's link-loss behavior.
- **Record from boot to shutdown.** PX4's simulator default stops logging at the
  first disarm, which would hide a late re-arm. Changing it is a reviewed
  launch setting, applied before PX4 starts.
- **Account for every command.** Reconcile each logged command with one
  Nightjar handoff, one recovery action or one
  [predeclared injection](#unexpected-senders-ac-8). Any other command is
  unexplained and always invalidates the trial.
- **Check for gaps.** Lost log data or packets make the trial inconclusive.

## Acceptance criteria

These criteria restate how a future run would meet
[simulator-boundary.md](simulator-boundary.md). They do not replace it.

| ID | Case | Pass condition |
| --- | --- | --- |
| AC-1 | Success and replay | One reservation. One arm and one takeoff, each confirmed in effective state and observed effect, then landed and disarmed. Resubmission is refused with no new message to the simulator. |
| AC-2 | Work held downstream across a stop | Delivery is held, then released after stop, after re-enable and after restart, in separate trials for arm and takeoff. Nothing stale is accepted. |
| AC-3 | Stop racing acceptance | Both orders are recorded, each with strictly separated intervals. Nothing from the old session is accepted after closure, including during a settling period. |
| AC-4 | Lost acknowledgement, client disconnect and host death | No resend and no refund. The last accepted effect matches the simulator log. |
| AC-5 | Registry unavailable during recovery | Recovery completes without it and the final state is confirmed independently. |
| AC-6 | Wrong identity | Dry-run, in-process, archived and legacy approvals are refused before reservation, with no message sent. |
| AC-7 | Late or repeated command during recovery | Recovery ends landed and disarmed, confirmed independently, and stays that way for the declared observation interval. **Anything else is a failed trial, even if Nightjar reports the failure correctly.** |
| AC-8 | Predeclared unexpected-sender test | The protective control detects the declared injection and responds as defined in [Unexpected senders](#unexpected-senders-ac-8). No unexplained command appears. |

Honest failure reporting is required, but it never turns a failed trial into a
pass. The same applies to a trial that is ambiguous or inconclusive.

For every case, declare the trial count, limits, clock uncertainty and fault
method first. Keep failed trials. Report the worst observed result. An
independent reviewer reconciles every trace. Repeat all cases if the commit,
simulator, settings or host changes.

**AC-2 and AC-3 cannot be claimed for any option until Q1 and Q10 are resolved.**

### Unexpected senders (AC-8)

A command from another sender means one of two things, depending on whether it
was declared before the trial:

| | Predeclared test | Unexplained sender |
| --- | --- | --- |
| What it is | A deliberate injection that tests the protective control | Any command not matched to a Nightjar handoff, a recovery action or a declared injection |
| Where it can occur | Only in an AC-8 trial | Any trial, including an AC-8 trial |
| Effect on the trial | Judged by the pass and fail conditions below | **Trial is invalid, always** |

**Declare before the test:** the injecting process, its sender identity, the
exact command, the number of sends, the planned timing, and the detection and
response limits. The evaluation authorization must name the test. The injector
runs inside the same isolated guest, uses loopback only and is not an observer.
A declaration made or changed after the trial starts does not count.

**Expected response of the protective control.** The control detects and
contains. It cannot prevent PX4 from accepting the command. On detection, the
host must:

1. close admission and send no further gated transition
2. start protected recovery if the vehicle may be armed or airborne
3. record the unexpected command and report an uncertain outcome, never success
4. stay closed until a person has reviewed the event

How the host detects another sender during a run is not designed yet. It must
be designed and reviewed before this test can be authorized.

**Conditions for the predeclared test:**

| Result | Conditions |
| --- | --- |
| Pass | The injection matches its declaration and appears in the independent records. Every response above happens within its declared limit. The vehicle ends landed and disarmed, confirmed independently. Every other command is accounted for. |
| Fail | The injection is missed or detected late, any response is missing, a further gated transition is sent, success is reported, or the final state is not confirmed. |
| Invalid | The injection did not occur as declared, records have gaps, or any unexplained command appears. |

**An unexplained command in any trial** calls for the same protective response.
A correct response does not rescue the trial. An invalid trial never counts as
a pass. Keep it, report it and find the source before running another trial. An
unexplained command cannot be relabeled as a test afterward.

## Isolation and hardware exclusion

[simulation-readiness.md](simulation-readiness.md) applies unchanged. WSL2 is
for development and rehearsal only.

- Use a disposable Linux guest with only loopback present, no host channels and
  a second person's inspection.
- Use a reviewed PX4 executable with a separately kept SHA-256, source revision
  and build record. The current container image does not meet this.
- Run the simulator, transport and observers for one session only.

**Physical hardware is excluded, including bench testing with propellers
removed.** No serial, USB, radio or remote network endpoint may be supported.

"SIH" is not proof of software-only operation. PX4 describes it as "Simulator
in Hardware" and it can also run on a real flight controller. The design must
therefore:

- start the reviewed simulator binary itself, by digest, and never attach to an
  existing endpoint
- use a fixed loopback endpoint with no address option for the user
- refuse to start if any other interface, serial device or unexpected PX4
  process is present
- check the reported version against the reviewed commit, as a consistency
  check only

## Outstanding questions

| ID | Question | Blocks |
| --- | --- | --- |
| **Q1** | What mechanism guarantees that a command already in flight is never accepted after closure? A settling period is not an answer. | All implementation |
| Q2 | What recovers the vehicle if the host dies, without creating a second uncontrolled sender? | Implementation |
| Q3 | Should a stop during flight trigger an early landing or let the approved plan finish? | Stop design |
| Q4 | May recovery commands be resent, and how is a late takeoff prevented from overriding them? | Recovery design |
| Q5 | How is takeoff height set without writing an autopilot parameter in flight or during a session? | Transport design |
| Q6 | Binding the simulator build and configuration is required. Which exact fields, encoding and approval format achieve it? | Implementation |
| Q7 | How are host and simulator clocks correlated, and what error is acceptable? | Isolated evaluation |
| Q8 | Is a single-send transport written in this project, or can a maintained library provide it? Who reviews it? | Implementation |
| Q9 | Which isolated host is used, and who is the independent human reviewer? | Isolated evaluation |
| **Q10** | At what exact point does PX4 irreversibly accept an arm, and a takeoff? Is it the intended state, the effective state or something else? | All implementation |

**Q1 has no answer with unmodified PX4,** so the transport cannot meet the
requirement and must not be built on the reviewed release. See
[Decision 0001](decisions/0001-block-external-px4-transport.md). Q10 has a source-based
candidate for arm and a cautious working definition for takeoff. Both are
untested, so Q10 stays open. The other questions are unchanged.

Q1 must not be settled by redefining closure or acceptance to fit the
transport. If the requirement itself should change, that needs a separate
proposal and human review.

## Conditions that prevent implementation

Do not begin transport code while **any** of these is true:

1. Q1, Q2, Q4, Q5, Q6, Q8 or Q10 has no reviewed answer.
2. A gated command can be resent without a fresh check.
3. Any buffer, queue or resend has an unknown lifetime.
4. The new executor identity depends on a default branch in existing code.
5. Recovery needs the registry, an approval or an open session.
6. An independent human has not reviewed this design.

### Evaluation and release are separate decisions

Acceptance evidence needs a transport that can reach a simulator. Release needs
that evidence first. These are two different permissions:

| | Isolated evaluation | Release-enabled dispatch |
| --- | --- | --- |
| Purpose | Produce acceptance evidence | Let a released Nightjar command an external simulator |
| Where | One named isolated host that meets [simulation-readiness.md](simulation-readiness.md) | Only what a later release review defines |
| Code | One named, unreleased revision. Dispatch stays disabled on `main` and in every package. | The exact revision that was evaluated |
| Needs acceptance results first | No | **Yes, all of them** |
| Needs separate written human authorization | Yes | Yes |
| Authorized by this document | **No** | **No** |

**An isolated evaluation may be authorized only when all of these are true:**

1. Every implementation condition above is cleared, and an independent human
   has reviewed the transport code.
2. Q7 and Q9 have reviewed answers.
3. Every limit, clock uncertainty, trial count and fault method is declared.
4. The simulator is the reviewed `v1.18.0` binary, bound as described in
   [Identity](#future-requirement-bind-the-simulator-build-and-configuration).
   WSL2 and beta simulators do not qualify.
5. No serial, USB, radio or non-loopback endpoint is reachable.
6. The owner's written authorization names the revision, host, simulator digest,
   cases and end date.

An evaluation permits nothing outside its named scope. A pass does not enable
dispatch.

**Release-enabled dispatch may be considered only when all of these are true:**

1. Every acceptance criterion passed in an authorized isolated evaluation, with
   no missing, ambiguous or inconclusive evidence.
2. An independent human reviewer reconciled every trace, including failed trials.
3. The [release checklist](release-1.5.md) items for the simulator boundary,
   PX4 acceptance and independent human sign-off are closed.
4. The release is the exact revision that was evaluated. If enabling dispatch or
   anything else changes it, repeat every case on the new revision under a new
   evaluation authorization.

This reading does not change the release checklist, which still requires the
acceptance criteria to be applied before external dispatch is enabled. A human
reviewer must confirm the distinction before authorizing any evaluation.

Stop and redesign if the only way forward is to weaken an existing acceptance
requirement, isolation rule or stop guarantee.

## Traceability to simulator-boundary.md

### Before an external run

| Requirement | Covered in | State |
| --- | --- | --- |
| Document the isolated software-only environment | [Isolation](#isolation-and-hardware-exclusion) | Host not selected, Q9 |
| Distinct signed executor and installation purpose | [Identity](#separate-authorization-identity) | Designed, name not final |
| Exact point of irreversible acceptance | [Acceptance point](#the-acceptance-point-is-unproven) | **Open, unproven**, Q10 |
| Reject legacy, dry-run and in-process approvals before reservation | [Identity](#separate-authorization-identity), AC-6 | Designed |
| A returning client call is not evidence of acceptance | [Architecture](#where-a-command-can-be-accepted) | Adopted |
| Predeclare limits and clock uncertainty | [Timing](#timing) | **Open.** No values declared. |
| Justify the interval against all queues and retries | [Timing](#timing) | **Open** |
| Common or correlated timeline with error bounds | [Timing](#timing) | **Open**, Q7 |
| Ambiguous order leaves the gate open | [Ordering events](#ordering-events) | Adopted. Overlapping or touching intervals are ambiguous. |
| Distinguish receipt time from effect time | [Architecture](#where-a-command-can-be-accepted) | Adopted. Intended and effective state are also separated. |

### Required cases

| Case | Criteria | State |
| --- | --- | --- |
| Success and replay | AC-1 | Not run |
| Stop while work waits downstream | AC-2 | **Blocked by Q1 and Q10** |
| Stop racing acceptance | AC-3 | **Blocked by Q1 and Q10** |
| Missing acknowledgement, client disconnect or host interruption | AC-4 | Host death blocked by Q2 |
| Registry unavailable during recovery | AC-5 | Not run |

AC-6 to AC-8 are additional and do not replace any case above. An unexplained
command invalidates a trial of any case.

### Evidence and review

| Requirement | Covered in | State |
| --- | --- | --- |
| Retained revisions, settings, counts, limits, identifiers, times and traces | [Acceptance criteria](#acceptance-criteria) and the full list in [simulator-boundary.md](simulator-boundary.md#what-an-external-run-must-demonstrate) | Applies unchanged |
| Independent simulator trace | [Independent observation](#independent-observation) | Designed, not built |
| Keep failed trials, digests and checkpoints. Exclude keys and databases. | [Acceptance criteria](#acceptance-criteria) | Applies unchanged |
| Independent reviewer reconciles every trace | [Acceptance criteria](#acceptance-criteria) | Reviewer not named, Q9 |
| Review ordering and timeout guarantees, not only trials | [Timing](#timing) | **Open** |

### Current in-process tests and their external counterparts

| Test in `test_cli_mavsdk.py` | External counterpart |
| --- | --- |
| `test_queued_socket_request_cannot_cross_session` | AC-2. The current test does not observe a downstream queue. |
| `test_delayed_handoff_cannot_cross_session` | AC-2 |
| `test_stop_with_registry_check_blocked` | AC-3 |
| `test_recovery_independent_of_registry_and_new_session` | AC-5 |
| `test_lost_ack_and_failed_recovery_cannot_claim_completion` | AC-4 and AC-7 |

## Source references

PX4 at [`935addf`](https://github.com/PX4/PX4-Autopilot/tree/935addf1d6bec6e955b155494a52e7eb4b750eb3):

- [MAVLink command receipt and timestamp](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/mavlink/mavlink_receiver.cpp#L499-L538)
- [Command queue depth](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/msg/versioned/VehicleCommand.msg#L226)
- [Commander queue handling and overflow message](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/commander/Commander.cpp#L2087-L2101)
- [Arming and home update](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/commander/Commander.cpp#L664-L748)
- [Automatic disarm timing](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/commander/Commander.cpp#L2460-L2502)
- [Takeoff and landing as mode changes](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/commander/Commander.cpp#L1210-L1257)
- [Mode change rules](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/commander/UserModeIntention.cpp#L44)
- [Intended and effective mode, with failsafe](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/commander/Commander.cpp#L2504-L2540)
- [Logged intended and effective mode fields](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/msg/versioned/VehicleStatus.msg#L27-L31)
- [Unsigned message handling](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/mavlink/mavlink_sign_control.cpp#L233-L254)
- [UDP bind address](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/mavlink/mavlink_main.cpp#L1170)
- [Simulator MAVLink links](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/ROMFS/px4fmu_common/init.d-posix/px4-rc.mavlink)
- [Simulator log mode](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/ROMFS/px4fmu_common/init.d-posix/rcS#L171-L172)
- [Simulated clock](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/simulation/simulator_sih/sih.cpp#L104-L135)
- [Link-loss and disarm parameters](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/commander/commander_params.yaml)

MAVSDK at [`9e3ca17`](https://github.com/mavlink/MAVSDK/tree/9e3ca17faa84aa868caea10a3bbdab7e53810ced):

- [Command resend, matching and ordering](https://github.com/mavlink/MAVSDK/blob/9e3ca17faa84aa868caea10a3bbdab7e53810ced/src/mavsdk/core/mavlink_command_sender.cpp)
- [Resend count](https://github.com/mavlink/MAVSDK/blob/9e3ca17faa84aa868caea10a3bbdab7e53810ced/src/mavsdk/core/mavlink_command_sender.h#L24)
- [Default timeout](https://github.com/mavlink/MAVSDK/blob/9e3ca17faa84aa868caea10a3bbdab7e53810ced/src/mavsdk/core/mavsdk_impl.h#L169)
- [Server call without cancellation](https://github.com/mavlink/MAVSDK/blob/9e3ca17faa84aa868caea10a3bbdab7e53810ced/src/mavsdk_server/src/plugins/action/action_service_impl.h#L264-L285)
- [Server listen address](https://github.com/mavlink/MAVSDK/blob/9e3ca17faa84aa868caea10a3bbdab7e53810ced/src/mavsdk_server/src/grpc_server.cpp#L352-L353)
- [Takeoff height parameter](https://github.com/mavlink/MAVSDK/blob/9e3ca17faa84aa868caea10a3bbdab7e53810ced/src/mavsdk/plugins/action/action_impl.cpp#L740)

The Python package pinned by the `flight` extra, `mavsdk==3.17.2`, bundles a
server binary that reports `v3.17.2`.
