# Threat Model

Phase 4C covers the in-process model. PX4 acceptance evidence applies only to the historical v1 release.
Every mitigation below names the code that implements it. Anything not yet
built is listed under residual risk, not as a mitigation.

## Trust boundaries

**Untrusted input.** Nightjar treats all of the following as untrusted:

- LLM planner output
- mission files
- ATAK and map clients
- requests to the validation service
- approval envelopes, until they have been verified
- audit or ledger files opened in the Observatory inspector or Nightjar Forensics

**Trusted.** The design assumes the following are trustworthy:

- policy limits defined in code
- the approver's private key
- the executor host operating system
- the nonce database
- audit checkpoints retained outside the file under review

**Partially trusted.** PX4 telemetry is used to obtain home and to confirm flight
state. It is not authenticated.

## Assets

- Vehicle control and flight safety
- Approval signing key
- Mission and policy integrity
- Audit and rejection-ledger integrity
- Location data (home position, mission geometry)

## Threats, mitigations and residual risk

| # | Threat | Mitigation in code | Residual risk |
|---|---|---|---|
| T1 | Prompt injection changes mission intent | The planner only parses (`planner.py`). Every mission passes the deterministic `PolicyEngine` and needs human-signed approval. | A policy-compliant but unwanted mission can still be proposed. The offline reviewer sees escaped proposal text separately from normalized actions. A reviewer may still accept misleading intent. |
| T2 | Malformed planner output bypasses validation | `StrictModel`: `extra="forbid"`, `allow_inf_nan=False`, discriminated action union, 1–10 actions, mandatory `land`/`return_home` ending | Pydantic lax mode coerces types, for example `"5"` to `5`. The hash is taken after normalization. |
| T3 | Unknown fields smuggle instructions | `extra="forbid"` on missions, actions and approval payloads | — |
| T4 | Signed policy violation | The host evaluates the proposal and rechecks policy during reservation. | All decisions depend on trusted host policy. |
| T5 | Approval replay | v2 uses one transactional nonce table across key rotation, then checks the committed row before admission. | Database rollback or independent installations can lose replay history. |
| T6 | Approval-key compromise | Both hosts check enrollment, pin and enable UUID through admission. Stop and revoke a suspect key. | A stolen active key can sign until disabled. Processes under the host account are trusted. Use an isolated installation for the model. Legacy dispatch is disabled. |
| T7 | Policy self-modification | `PolicyLimits` is a frozen dataclass. The CLI uses code defaults, and the policy hash is signed into the approval. | Anyone who can edit the code or the installed package can change the limits. |
| T8 | Home or frame substitution | The model supplies fixed synthetic home telemetry. It is bound into the approval (`home_sha256`, frame, e7/mm integers) and re-checked against live telemetry within tolerance (`home_check`). | Telemetry is unauthenticated. Home is checked at execution points, not continuously in flight. |
| T9 | GPS spoofing or degradation | Home re-verification detects a large home jump. Bounded geometry limits exposure. | In-flight spoofing is not detected. Nightjar relies on PX4 failsafes. |
| T10 | Telemetry loss or stale state | Connection, takeoff and landing timeouts. Bounded recovery and disarm-on-ground handling in `MavsdkExecutor`. | Tested only in PX4 SIH. |
| T11 | Compromised companion computer or MAVLink injection | The executor changes local model state only. The optional snapshot client reads telemetry separately. | MAVLink is unauthenticated. A compromised executor OS is out of scope. |
| T12 | Audit log tampering | v1 hash chain per file (`audit_chain.py`). `nightjar audit verify` checks it offline, with an optional trusted checkpoint. | Without an independently kept checkpoint, truncation or a full rewrite passes. There is no automatic external anchoring. |
| T13 | Lost rejection evidence | The rejection ledger is best-effort by design: a refusal stands even if logging fails, and failures go to a stderr fallback. | A failed write leaves a gap. The ledger cannot detect missing refusals. |
| T14 | Location data leaks into logs | Validation service request logging is disabled. Rejection ledger records omit raw inputs (tested). | Audit records store bound and live home coordinates in plaintext (`home_check`). |
| T15 | Validation service abuse | Loopback-only bind, which is not configurable. Single POST route, 64 KiB body limit. Every handler consumes the request body, or refuses it and closes the connection, so body bytes are never parsed as a request. Each request must arrive within a 10-second monotonic deadline that partial progress and idle keep-alive cannot extend. Response writes have an absolute deadline 20 seconds after that same start. Connections above 16 are closed before a worker thread is created (tested). Imports nothing that can authorize or execute (tested). | `Access-Control-Allow-Origin: *` lets any page in the operator's browser query it. A local client or page can still occupy all 16 connections and deny service to others. Revisit before it leaves USB. |
| T16 | Malicious evidence files in review tools | Inspector: CSP `connect-src 'none'`, size, record and depth limits. Forensics: stdlib-only, bounded line reads, strict UTF-8, duplicate-key and recursion handling, no overwrite of existing files. | Both tools treat evidence as unverified. Neither establishes authorization or writer identity. |
| T17 | Clock manipulation | The host checks UTC expiry and the original monotonic cutoff before both model transitions. | A host whose clock is wrong can accept an approval that is already expired or not yet valid. |
| T19 | A stale session acts after stop or key rotation | The simulator host rechecks the committed reservation and enable UUID at each model transition. The stop gate covers synchronous state updates. | A committed transition cannot be recalled. External SDK ordering is unproven. The signed executor is `mavsdk-sim`. The previous v2 `mavsdk` name is archive-only. Future transports must use a distinct signed identity. |
| T18 | Camera text manipulating a vision model | Not applicable. No vision pipeline exists. | Reassess if one is added. |

## Out of scope

- Physical flight and hardware-in-the-loop testing
- A fully compromised executor host
- Distributed replay protection
- Production key management

## Change log

- Original model (Phase 0): ten initial threats.
- This revision maps those threats to the code that now mitigates them. It also adds key compromise, home substitution, evidence-tool input, the validation service, clock and rejection-ledger threats.
