# External simulator authorization: feasibility assessment

**Status: research record. [Decision 0001](decisions/0001-block-external-px4-transport.md)
adopts its Q1 conclusion. Nothing here is implemented or authorized.** External dispatch stays disabled. No requirement, isolation rule
or human approval is relaxed. If this conflicts with
[simulator-boundary.md](simulator-boundary.md) or
[px4-transport-design.md](px4-transport-design.md), those documents win.

| Item | Value |
| --- | --- |
| Nightjar baseline | `49604ba54f2453b9bf3338229876cca2c0675589` |
| Simulator assessed | PX4 `v1.18.0`, unmodified, commit `935addf1d6bec6e955b155494a52e7eb4b750eb3`, software SIH quadrotor |
| Method | Source reading and reasoning. **No simulator was run.** |

## Recommendation: redesign

**Do not proceed with the current transport design.** It cannot meet the strict
stop rule with unmodified PX4. This follows from how any separate process
receives commands. More testing or a better transport would not change it.

| Question | Verdict | Confidence |
| --- | --- | --- |
| Q1. Can unmodified PX4 guarantee no acceptance after closure? | **No** | High. Follows from stated assumptions, not from timing. |
| Q10. When does a transition become irreversible? | **Arm: one clear candidate. Takeoff: no single point.** | Arm high, takeoff moderate. Both untested. |
| Can internal commands be told apart from unexplained external ones? | **Only with conditions. PX4 cannot prove it.** | High on the limits. Untested in flight. |

Q1 alone decides the recommendation. If no
[redesign direction](#redesign-directions) is approved by a human reviewer,
**stop** the external PX4 work. The in-process model remains the only supported
simulation either way.

## How to read the evidence

| Label | Meaning |
| --- | --- |
| **S** | Read in PX4, MAVSDK or Nightjar source. Not observed running. |
| **R** | Reasoned from stated assumptions |
| **O** | Seen in the WSL2 rehearsal on `v1.18.0-beta1`. Context only, never acceptance evidence. |

## Q1: Can PX4 satisfy the strict closure guarantee?

### The requirement

[key-custody.md](key-custody.md#stop-and-command-ordering-phase-4) and
[simulator-boundary.md](simulator-boundary.md#what-an-external-run-must-demonstrate)
together require all of these:

1. No old-session command is accepted after closure.
2. A responsive supervisor acknowledges closure within two seconds. The stop
   path never waits for a worker or recovery.
3. Recovery stays available and independent. The process responsible for it is
   never killed.

The current design adds a fourth condition: PX4 is the unmodified, reviewed
release.

### Why these conflict (R)

Assume only that PX4 runs as a separate process, that it acts on the messages it
receives, and that delivery and processing take some time.

Compare two cases that start the same way:

- **Case A:** Nightjar sends an arm command. No stop happens. PX4 accepts it
  after some delay.
- **Case B:** Nightjar sends the same command. A stop closes admission during
  that delay.

Until something about the stop reaches PX4, **both cases look identical to it.**
It accepts in case A, so it also accepts in case B, after closure.

Three common answers do not help:

- **A shorter delay** narrows the window but never removes it. The stop only
  has to land inside it.
- **Sending a cancel message** puts the same problem on a second message.
- **A longer observation period** can show that a violation happened. It
  cannot prevent one.

The in-process model avoids this because the transition and the stop check are
one memory update.

### PX4 features considered

| Feature | Why it does not meet the requirement | Evidence |
| --- | --- | --- |
| Arm authorization (`COM_ARM_AUTH_REQ`) | PX4 asks an outside system before arming, which looks promising. The reply is another message in flight. It covers arming only, and the code does not check who sent the reply. An approval also stays valid for a time. | S, R |
| Signed MAVLink | Shows that the sender holds a shared key. Carries no Nightjar session or stop state. | S, R |
| Pausing PX4 at the stop | Queued commands remain and run when it resumes. Recovery needs it to resume. | R |
| Ending the PX4 process at the stop | Prevents later acceptance once exit is confirmed, but destroys the vehicle state that recovery must land and confirm. | R |
| Fresh simulator per session | Protects the next session. Does nothing for a command in flight when the stop arrives. | R |

**Verdict: not feasible** under the existing requirements. Any design has to
give up one of the four conditions above. Only the fourth can change without
weakening a stop requirement.

## Q10: When does a transition become irreversible?

"Irreversible" can mean three things, and they occur at different times:

| Sense | Meaning |
| --- | --- |
| Cannot be recalled | Nightjar can no longer withdraw the command |
| **Binding** | PX4 will carry the transition out unless something else intervenes |
| Cannot be undone | No later command restores the earlier state |

[simulator-boundary.md](simulator-boundary.md) concerns acceptance, which is
closest to the **binding** sense. A human reviewer should confirm that reading.

### Arm

The binding point is the assignment that sets the arming state inside
`Commander::arm()` (S). Every check that can refuse comes before it. The armed
output is published later in the same Commander pass.

- PX4 records `armed_time` immediately before that assignment and logs it. Arm
  is therefore closely timestamped.
- Arming can be undone by a disarm, but the fact that it happened cannot.

### Takeoff

There is **no single point** (S):

| Stage | What can still stop it |
| --- | --- |
| Intended mode set and acknowledged | Another mode command, a failsafe or a disarm |
| Effective mode becomes takeoff | The same |
| Motors spool up and thrust ramps | The same |
| Vehicle leaves the ground | Only landing. An ordinary disarm is refused. |

The most cautious choice is the **first** stage, when the intended mode is set.
From there PX4 needs no further command from Nightjar to take off, provided the
vehicle is armed.

**Two behaviors make takeoff harder to reason about:**

- **Takeoff can be accepted while disarmed.** PX4 always allows a mode change
  then. The vehicle stays on the ground, but a later arm is enough to start the
  takeoff. PX4's own console command works in this order, takeoff then arm.
- **So a stale takeoff can lie dormant.** It may reach PX4 after recovery has
  disarmed, have no visible effect, then act when a later session arms.
  Checking only that the vehicle is landed and disarmed would miss it. Any
  design must also check the intended mode.

**Verdict:** a documented answer is achievable for arm. For takeoff, the first
stage is a cautious working definition, not a proven point. Standalone tests
would still be needed, with separate approval. Answering Q10 does not change
the Q1 verdict.

## Command provenance

### What PX4 records

Each logged command carries a source system, source component and a
`from_external` flag. It does **not** record which PX4 module or process issued
it, or whether the message was signed (S).

| Path into PX4 | Flag in the log | Can it mislead? |
| --- | --- | --- |
| MAVLink command | External, set by PX4 itself | The flag holds. The sender IDs are whatever the sender claims. |
| DDS command topic or service | **Whatever the sender supplies** | Yes. An outside process can label itself internal. The client starts by default in the simulator. |
| PX4 console | Internal | Yes. A person or program at the console looks like PX4 itself. |
| PX4 command socket in `/tmp` | Internal | Yes. Another local process with access can run console commands. |
| PX4's own modules | Internal | No, but the module is not named. |

The rehearsal matches the console row. Its console takeoff was reported as
"Armed by internal command" (O).

### Changes that involve no command

Reconciling commands alone would miss transitions (S):

- PX4 switches itself from takeoff to hold when the climb finishes.
- PX4 can disarm itself after landing, after inactivity or in a failsafe.
- Radio or joystick input can arm the vehicle through a separate
  `action_request` message. That input can also arrive over MAVLink.

### Legitimate commands that would look unexplained

- PX4's navigator issues commands in some cases, such as an aborted landing, a
  nearby aircraft or a mission item. From the source, none is expected in a
  plain takeoff, hold and landing. This is untested.
- MAVSDK sends its own housekeeping commands, such as requests for telemetry
  rates. They are external and are not Nightjar handoffs.

### Verdict

**PX4's records can support an accounting of commands. They cannot
authenticate one.** A reliable distinction would need all of these:

1. The DDS client is not running.
2. The console is detached and the command socket is unreachable by any other
   process.
3. Radio, joystick and mission inputs are absent.
4. An isolated guest enforces sole access to the command link.
5. Passive capture independently matches each external command to a Nightjar
   handoff.
6. Every arming and mode change is reconciled, not only every command.
7. Any expected internal command is on a reviewed list, fixed before the trial,
   with its exact type and trigger.

Item 7 is a proposal. It is **not** an exception to the current rule. Until a
human reviewer approves such a list, every unmatched command still invalidates
the trial.

These conditions prevent ambiguity. They do not detect an intruder, so
[AC-8](px4-transport-design.md#unexpected-senders-ac-8) would still need its
own live detection design.

## Redesign directions

None is authorized. Each needs its own proposal and human review.

| Direction | Stop requirements | Main cost |
| --- | --- | --- |
| **1. Shared commit point inside a modified simulator** | Could keep all three | The simulator is no longer the reviewed release. New trusted code must cover every command path. |
| **2. Simulator stepped inside Nightjar's process** | Could keep all three | Loses PX4's independence, and with it much of the reason for an external test |
| **3. Stop waits for the in-flight command** | **Changes requirement 2** | A stalled simulator leaves the stop unconfirmed |
| **4. Accept a bounded window after a stop** | **Breaks requirement 1** | Rejected. It relaxes the strict rule. |

**Direction 1 is the only one worth a paper study now.** It has a serious catch.
Checking the stop state just before PX4 changes state is not enough, because PX4
can stall between the check and the change. **The commit must itself be the
state change**, in a single shared step that the stop also uses. It must not
depend on a lock that a stalled simulator could hold. Whether PX4 could be
changed that way is unknown.

Before studying it, decide whether testing a modified simulator still answers
the question Nightjar needs answered.

## Assumptions and limitations

- The Q1 result assumes a separate PX4 process that decides from the messages it
  receives. A design that breaks that assumption needs a new assessment.
- It covers only PX4 `v1.18.0`. The reasoning applies to other simulators with
  the same structure, but their features were not examined.
- Source reading can miss build options, startup changes and timing effects.
  The list of command paths may be incomplete.
- No measurement was made. This assessment gives no timing limits.
- The WSL2 rehearsal does not count as acceptance evidence.
- This was written by an AI assistant. It is not independent human review.

## Corrections needed in the merged design

**Update:** both corrections have since been made, alongside
[Decision 0001](decisions/0001-block-external-px4-transport.md). The original finding
follows.

This research found two statements in
[px4-transport-design.md](px4-transport-design.md) that need correcting.
Neither affects its conclusions, and this change does not edit them:

1. It says point C has no timestamp of its own. That holds for takeoff. For
   arm, PX4 logs `armed_time`.
2. It lists 10 seconds before PX4 disarms an idle armed vehicle. The code adds
   the spool-up time, so the default is **11 seconds**.

## Decisions for review

1. Is the Q1 verdict accepted? If so, the current transport design stops here.
2. Should Direction 1 get a paper study, or should external PX4 work stop?
3. Is "binding" the right reading of irreversible acceptance?
4. Should the two corrections be made in a separate documentation change?

## Source references

PX4 at [`935addf`](https://github.com/PX4/PX4-Autopilot/tree/935addf1d6bec6e955b155494a52e7eb4b750eb3):

- [Arming checks, timestamp and state change](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/commander/Commander.cpp#L664-L748)
- [Console takeoff, then arm](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/commander/Commander.cpp#L433-L445)
- [Console command source fields](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/commander/Commander.cpp#L166-L189)
- [Actions that bypass commands](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/commander/Commander.cpp#L1835-L1869)
- [Automatic switch from takeoff to hold](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/commander/Commander.cpp#L2211-L2220)
- [Automatic disarm](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/commander/Commander.cpp#L2460-L2502)
- [Intended and effective mode, with failsafe](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/commander/Commander.cpp#L2504-L2540)
- [Mode changes while disarmed](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/commander/UserModeIntention.cpp#L44-L87)
- [Arm authorization](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/commander/Arming/ArmAuthorization/ArmAuthorization.cpp)
- [Takeoff stages in the position controller](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/mc_pos_control/Takeoff/Takeoff.cpp#L48-L111)
- [Command source fields](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/msg/versioned/VehicleCommand.msg#L236-L241)
- [External flag set for MAVLink](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/mavlink/mavlink_receiver.cpp#L528-L537)
- [DDS command service](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/uxrce_dds_client/vehicle_command_srv.cpp#L52-L64)
- [DDS command topics](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/uxrce_dds_client/dds_topics.yaml#L188-L192)
- [DDS client startup](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/ROMFS/px4fmu_common/init.d-posix/rcS#L326)
- [Local command socket](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/platforms/posix/src/px4/common/px4_daemon/sock_protocol.cpp#L44-L48)
- [Command issued on an aborted landing](https://github.com/PX4/PX4-Autopilot/blob/935addf1d6bec6e955b155494a52e7eb4b750eb3/src/modules/navigator/land.cpp#L103-L118)

MAVSDK at [`9e3ca17`](https://github.com/mavlink/MAVSDK/tree/9e3ca17faa84aa868caea10a3bbdab7e53810ced):

- [Telemetry rate command](https://github.com/mavlink/MAVSDK/blob/9e3ca17faa84aa868caea10a3bbdab7e53810ced/src/mavsdk/core/system_impl.cpp#L1323)
