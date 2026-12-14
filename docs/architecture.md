# Architecture

Nightjar is a single-host, software-only research project. The planner is untrusted.
It can propose a mission but cannot sign or execute it. Deterministic policy
checks run independently of the planner. The CLI submits bounded mission and
approval bytes to a trusted POSIX host, which checks policy again.

## Trust boundaries

```mermaid
flowchart TD
    P[Untrusted planner] -->|Proposal| V[Schema and deterministic policy]
    V --> R[Human review and v2 signature]
    R --> H[Host parses and rechecks policy]
    H --> K[Check registry purpose, key and signature]
    K --> N[Reserve nonce in SQLite]
    N --> G[Supervisor checks session and reservation]
    S[Administrator stop] --> G
    G --> D[Dry-run evidence]
    G --> M[In-process model]
    M --> A[Lifecycle log]
    M --> C[Independent recovery on failure]
    C --> A
    H --> L[Rejection ledger on refusal]
```

## Authority

A trusted administrator provisions a single purpose, retains an independent
pin and explicitly enables a fresh session. The host owns policy, enrollment
and replay state. A signed proposal binds the installation, key, executor,
mission and policy hashes, home and frame, time window and nonce. A signature
alone cannot open a stopped session. Keep the trusted account isolated.

The approved vocabulary includes takeoff, hold, goto, return home and land.
The local model supports only takeoff, hold and land. Capability checks
precede reservation. Each purpose has a separate socket and registry.

## Ordering and recovery

Reservation spends an approval once. Before each controlled model transition,
the host checks the exact reservation, purpose, enabled session and deadlines.
The stop gate protects only the in-memory update. Acknowledgements and recovery
happen outside it. A stop cannot recall a completed transition. Recovery does
not require an enabled key or an available registry.

A lifecycle log is mandatory at start. A refusal remains final if its
best-effort ledger write fails. Retain chain checkpoints separately. Read
the [operator guide](key-custody.md), [threat model](threat-model.md) and
[acceptance limits](release-1.5.md) before interpreting the evidence.
