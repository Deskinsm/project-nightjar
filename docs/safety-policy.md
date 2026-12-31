# Safety Policy v0.1

## Default limits

| Control | Limit |
|---|---:|
| Maximum altitude | 10 m |
| Maximum horizontal distance from home | 30 m |
| Maximum hold duration | 60 s |
| Maximum total hold time per mission | 120 s |
| Maximum actions per mission | 10 |

These are conservative development limits, not statements of legal operating limits.

## Hold duration limits

Two separate layers check hold durations.

| Layer | Limit | Result when exceeded |
|---|---:|---|
| Mission schema, each hold | 86,400 s | The mission fails to load. Policy never runs. |
| Default policy, each hold | 60 s | Policy rejects the mission. |
| Default policy, all holds in a mission | 120 s | Policy rejects the mission. |

**The 86,400-second ceiling is not an operational allowance.** It keeps
extreme numbers out of policy calculations and error messages. A hold of 61
to 86,400 seconds is valid input that the default policy still rejects.

A custom policy can change the 60-second and 120-second limits. It cannot
raise the schema ceiling.

## Required controls

- Explicit human approval before execution
- Deterministic validation of every mission
- Strict rejection of unknown fields
- Valid state transitions
- Safe mission termination
- Independent autopilot failsafes
- Manual RC override before physical testing
- Audit logging of planning, policy, approval, commands, and outcomes

## Prohibited capabilities

- LLM access to MAVSDK or MAVLink
- LLM access to a shell
- In-flight modification of safety limits
- Modification of flight-controller parameters
- Automatic arming
- Autonomous disabling of return-to-home, geofence, or battery failsafes
