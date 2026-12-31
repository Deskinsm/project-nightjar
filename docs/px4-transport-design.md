# Supervised PX4 simulation transport: architecture and acceptance design

**Status: draft for review. Nothing described here is implemented.**
External dispatch stays disabled. This document changes no authorization
behavior, isolation rule, acceptance requirement or package version. If it
conflicts with [simulator-boundary.md](simulator-boundary.md) or
[simulation-readiness.md](simulation-readiness.md), those documents win.

| Item | Value |
| --- | --- |
| Nightjar baseline | `d9598fb28b27dcf2ae3d697b965c65ea60e1945f` |
| Simulator for acceptance planning | PX4 `v1.18.0`, commit `935addf1d6bec6e955b155494a52e7eb4b750eb3`, SIH quadrotor, software build only |
| Client library examined | MAVSDK 3.17.2, commit `9e3ca17faa84aa868caea10a3bbdab7e53810ced` |
| Rehearsal environment | PX4 `v1.18.0-beta1` on WSL2, unchanged. Its results do not count here. |

The PX4 and MAVSDK statements below come from reading source at those
commits. **None has been tested.** Each needs confirmation in a trial before
anything relies on it. [Source references](#source-references) lists the files.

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
3. **Without modifying PX4, no option examined proves that nothing is accepted
   after a stop.** A command already in flight can still reach PX4 after
   admission closes. This is the main open question, [Q1](#outstanding-questions).

**Recommendation:** do not start implementation. Resolve Q1 first, using
option B with option D as the leading candidate.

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
        C[Commander<br/>state change]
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
    C->>C: C. State changes
    C-->>T: D. Acknowledgement
    Note over C: E. Effect observed
```

| Point | Meaning | Clock |
| --- | --- | --- |
| A | Nightjar can no longer recall the command | Host |
| B | PX4 decodes the message and timestamps it | Simulator |
| C | PX4 Commander changes arming state or flight mode | Simulator |
| D | Nightjar receives an acknowledgement, if any | Host |
| E | Telemetry or the simulator log shows the effect | Simulator |

**This document takes C as the point where PX4 irreversibly accepts a
transition.** A is where Nightjar loses control. Neither D nor a returning
client call shows when C happened. An accepted takeoff means the flight mode
changed. It does not mean the vehicle is airborne.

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

**Open:** v2 approvals do not bind the simulator build or launch settings.
Whether they should is [Q6](#outstanding-questions).

## Authorization lifecycle and replay protection

| Step | Requirement |
| --- | --- |
| 1. Before signing | Read home from the simulator. Never accept it from a client. |
| 2. Before reservation | Check policy, supported actions, executor, purpose, pin, key and signature. |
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
| B. Single-send transport owned by the supervisor | One gated handoff is one send. No hidden retries. | New security-sensitive code. A lost command becomes an ambiguous outcome. A stalled simulator can still accept it late. |
| C. Session check inside the simulator | Could refuse old work at the acceptance point | Requires a modified PX4, which is then no longer the reviewed release |
| D. Fresh simulator for every session | An old command has no live instance to reach after re-enable or restart | Does not cover a command in flight when the stop arrives. Teardown must not interrupt recovery or destroy evidence. |

**Option A should be rejected for arm and takeoff.** The current
[ordering rule](key-custody.md#stop-and-command-ordering-phase-4) says no
command may be queued downstream for later unchecked delivery.

**B with D is the leading candidate.** It removes repeats and separates
sessions. It leaves Q1 open. Writing a parameter to set takeoff height also
conflicts with the [prohibited capabilities](safety-policy.md#prohibited-capabilities),
so any option needs an answer to [Q5](#outstanding-questions).

## Emergency stop

Here, **stop closes admission. It does not cut motors, land the vehicle or
recall a sent command.** The three existing reports stay separate:

1. Admission closed, within the existing two-second target
2. Durable stop recorded
3. Key revocation committed, which is a separate operation

An external transport needs a fourth: **downstream settled.** It means evidence
shows that no earlier gated command can still be accepted. A stop must never
report it by default or infer it from a timeout. Until it is established, the
host must stay closed and refuse re-enablement.

| Stop arrives | Required result |
| --- | --- |
| Before the gate passes | Nothing is sent |
| After the gate passes, before C | **Unresolved, Q1** |
| After arm is accepted, before takeoff | Takeoff is never sent. Protected recovery disarms. |
| After takeoff is accepted | No recall. The existing plan or recovery must still land the vehicle. |
| During recovery | Recovery continues |

### Ordering guarantees that are missing

- **In-flight acceptance.** The boundary document requires no old-session
  acceptance after closure. A command sent just before closure can reach C just
  after it. The time between them has no proven upper bound if PX4 is stalled.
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
| Accepted | Simulator state shows the change | Continue |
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
| PX4 disarm if takeoff does not follow arming | 10 s | Simulator |

**Host and simulator time are different clocks.** The default SIH build
advances PX4's clock itself. It can run slower than real time, faster, or stop.
A host-side deadline does not bound simulator time.

| Limit to declare before any trial | Evidence needed |
| --- | --- |
| Gate decision to bytes sent (A) | Host timestamps under load |
| Bytes sent to acceptance (A to C) | Capture and simulator log on a correlated timeline, including a stalled simulator |
| Stop request to admission closed | Existing test, repeated with the transport under load |
| Admission closed to downstream settled | An argument covering every buffer, queue and resend, plus trials |
| Durable stop publication | Trials with a busy and a failed registry |
| Recovery to confirmed landed and disarmed | Trials for each failure case |
| Observation after stop or restart | Longer than the longest justified queue or resend lifetime |
| Clock offset, drift and error | Measured before, during and after each trial |

If the clock error is larger than the gap between two events, their order is
**ambiguous** and the trial does not pass. Trials can disprove a limit. They
cannot prove a worst case, so each limit also needs a reviewed argument from
the transport's design.

## Independent observation

Nightjar's own logs cannot confirm Nightjar's claims. A trial needs:

| Observer | Shows | Weakness |
| --- | --- | --- |
| Passive capture of the simulator link | Every message sent, repeats and timing | Does not show acceptance |
| PX4 log (`vehicle_command`, `vehicle_command_ack`, `vehicle_status`, `actuator_armed`, `vehicle_land_detected`) | Receipt, sender, result, arming time and landing on one clock | Produced by the system under test. Can drop data. |
| Nightjar host records | Gate, stop, reservation and recovery times | Not independent |

- **Observers send nothing.** That includes heartbeats, which could change
  PX4's link-loss behavior.
- **Record from boot to shutdown.** PX4's simulator default stops logging at the
  first disarm, which would hide a late re-arm. Changing it is a reviewed
  launch setting, applied before PX4 starts.
- **Account for every command.** Reconcile each logged command with one
  Nightjar handoff or recovery action. An unexplained command fails the trial.
- **Check for gaps.** Lost log data or packets make the trial inconclusive.

## Acceptance criteria

These criteria restate how a future run would meet
[simulator-boundary.md](simulator-boundary.md). They do not replace it.

| ID | Case | Pass condition |
| --- | --- | --- |
| AC-1 | Success and replay | One reservation, one arm and one takeoff accepted, then landed and disarmed. Resubmission is refused with no new message to the simulator. |
| AC-2 | Work held downstream across a stop | Delivery is held, then released after stop, after re-enable and after restart, in separate trials for arm and takeoff. Nothing stale is accepted. |
| AC-3 | Stop racing acceptance | Both orders are recorded with clock error. Nothing from the old session is accepted after closure. |
| AC-4 | Lost acknowledgement, client disconnect and host death | No resend and no refund. The last accepted effect matches the simulator log. |
| AC-5 | Registry unavailable during recovery | Recovery completes without it and the final state is confirmed independently. |
| AC-6 | Wrong identity | Dry-run, in-process, archived and legacy approvals are refused before reservation, with no message sent. |
| AC-7 | Late or repeated command during recovery | Recovery still ends landed and disarmed, or the trial reports failure. |
| AC-8 | Unexpected sender | A command from another source is detected and fails the trial. |

For every case, declare the trial count, limits, clock uncertainty and fault
method first. Keep failed trials. Report the worst observed result. An
independent reviewer reconciles every trace. Repeat all cases if the commit,
simulator, settings or host changes.

**AC-2 and AC-3 cannot be claimed for any option until Q1 is resolved.**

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
| **Q1** | How can "no acceptance after closure" hold for a command already in flight? Is a check at PX4's acceptance point required, or can a bounded and proven settling step satisfy the requirement as written? | All implementation |
| Q2 | What recovers the vehicle if the host dies, without creating a second uncontrolled sender? | Implementation |
| Q3 | Should a stop during flight trigger an early landing or let the approved plan finish? | Stop design |
| Q4 | May recovery commands be resent, and how is a late takeoff prevented from overriding them? | Recovery design |
| Q5 | How is takeoff height set without writing an autopilot parameter in flight or during a session? | Transport design |
| Q6 | Should an approval bind the simulator digest and launch settings? That would need a new approval format. | Identity design |
| Q7 | How are host and simulator clocks correlated, and what error is acceptable? | Acceptance trials |
| Q8 | Is a single-send transport written in this project, or can a maintained library provide it? Who reviews it? | Implementation |
| Q9 | Which isolated host is used, and who is the independent human reviewer? | Acceptance trials |

Q1 must not be settled by redefining closure or acceptance to fit the
transport. If the requirement itself should change, that needs a separate
proposal and human review.

## Conditions that prevent implementation

Do not begin transport code while **any** of these is true:

1. Q1, Q2, Q4, Q5 or Q8 has no reviewed answer.
2. A gated command can be resent without a fresh check.
3. Any buffer, queue or resend has an unknown lifetime.
4. The new executor identity depends on a default branch in existing code.
5. Recovery needs the registry, an approval or an open session.
6. An independent human has not reviewed this design.

Do not enable external dispatch, even with working code, while **any** of these
is true:

1. An acceptance criterion is unmet, inconclusive or missing evidence.
2. A required limit or clock uncertainty was not declared before the trials.
3. The run used WSL2, a beta simulator or an unreviewed binary.
4. A serial, USB, radio or non-loopback endpoint is reachable.
5. The [release checklist](release-1.5.md) items for the simulator boundary and
   PX4 acceptance are open.

Stop and redesign if the only way forward is to weaken an existing acceptance
requirement, isolation rule or stop guarantee.

## Traceability to simulator-boundary.md

### Before an external run

| Requirement | Covered in | State |
| --- | --- | --- |
| Document the isolated software-only environment | [Isolation](#isolation-and-hardware-exclusion) | Host not selected, Q9 |
| Distinct signed executor and installation purpose | [Identity](#separate-authorization-identity) | Designed, name not final |
| Exact point of irreversible acceptance | [Architecture](#where-a-command-can-be-accepted) | Proposed as C, untested |
| Reject legacy, dry-run and in-process approvals before reservation | [Identity](#separate-authorization-identity), AC-6 | Designed |
| A returning client call is not evidence of acceptance | [Architecture](#where-a-command-can-be-accepted) | Adopted |
| Predeclare limits and clock uncertainty | [Timing](#timing) | **Open.** No values declared. |
| Justify the interval against all queues and retries | [Timing](#timing) | **Open** |
| Common or correlated timeline with error bounds | [Timing](#timing) | **Open**, Q7 |
| Ambiguous order leaves the gate open | [Timing](#timing) | Adopted |

### Required cases

| Case | Criteria | State |
| --- | --- | --- |
| Success and replay | AC-1 | Not run |
| Stop while work waits downstream | AC-2 | **Blocked by Q1** |
| Stop racing acceptance | AC-3 | **Blocked by Q1** |
| Missing acknowledgement, client disconnect or host interruption | AC-4 | Host death blocked by Q2 |
| Registry unavailable during recovery | AC-5 | Not run |

AC-6 to AC-8 are additional and do not replace any case above.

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
- [Takeoff and landing as mode changes](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/commander/Commander.cpp#L1210-L1257)
- [Mode change rules](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/commander/UserModeIntention.cpp#L44)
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
