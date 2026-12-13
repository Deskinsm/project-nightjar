# Proposal 001 · Approval key custody and rotation

**Status — proposed for review.** Single-host software simulation only. No commands
or formats below are available yet. This addresses T5, T6 and T17 in the
[threat model](threat-model.md). PR #29 already covers the policy recheck in T4. The baseline is `a51a8ef`.

## Decision for the first version

Use one enrolled Ed25519 approval key at a time per simulation installation.
A key change invalidates every outstanding approval from its predecessor. There
is no grace period. Re-reviewing a short-lived simulation approval is cheaper
than maintaining two simultaneous signing authorities. Keep retired public
keys for historical review. Never let historical verification dispatch a mission.

Today `run` accepts a caller-selected `--public-key-file` and `--nonce-db`.
A signature proves possession relative to the supplied key. The current CLI
depends on its caller to choose both the right key and the right replay history.
Adding a signed identifier alone leaves that dependency intact.

| Role | Responsibility | Material |
| --- | --- | --- |
| Proposer | Submit a mission for review | Mission data only |
| Human approver | Review and explicitly sign one bounded proposal | Encrypted private key on the reviewer's account |
| Local administrator | Independently confirm the fingerprint, enroll, rotate or revoke | Public keys and local trust state |
| Trusted simulator process | Validate each request and consume one nonce | Enrolled public keys and replay state |

Mike may perform both human roles during research. This provides no independent
second-person approval. A validated key ID identifies a key. Establishing who
controlled it requires a separate enrollment record.

## Custody and enrollment

1. A proposed offline `nightjar keygen` creates a fresh Ed25519 key on the
   approver's account. Require encrypted PKCS#8 PEM. Prompt twice on a private
   terminal. Reject empty or mismatched passphrases and noninteractive use.
   Never accept secrets from arguments, environment variables or mission files.
   **Block persistent key generation until the encryption profile is reviewed.**
   An ephemeral export with cryptography 49.0.0 using `BestAvailableEncryption`
   produced PBES2 with PBKDF2-HMAC-SHA256, 2,048 iterations and AES-256-CBC.
   This observation is not a recommended work factor or a stable library
   contract. Select and benchmark a profile before shipping. Test the encoded
   algorithm, KDF parameters and salt length on each supported version. Refuse
   output outside the approved profile and never fall back to plaintext.
2. Create private material exclusively in an owner-controlled directory. Apply
   owner-only permissions at creation on POSIX. Require a verified private ACL
   on Windows or refuse generation there until supported. Never overwrite an
   existing key. Never copy private bytes into the repo, logs, evidence or
   simulator state. A lost key is replaced and revoked. No escrow in this version.
3. Export SubjectPublicKeyInfo PEM. Compute `key_id` as the full lowercase
   SHA-256 hex digest of the 32 raw Ed25519 public-key bytes, independent of
   PEM formatting. Compare the full fingerprint through a trusted channel
   separate from the transferred file. Record who confirmed it and when.
4. The administrator explicitly initializes a fresh installation, generating
   a random installation UUID and enrolling the confirmed public key. Reject
   non-Ed25519 keys, malformed identifiers, fingerprint mismatches and duplicates.
   Key generation or delivery of an envelope never enrolls a key.

### Independent administrator control

Keep the registry and nonces together in one SQLite file. A separate,
administrator-owned launcher configuration pins the absolute database path,
installation UUID, expected active key ID (or none), key-change generation
and an explicit enabled or stopped state. The simulator may read this file
but cannot replace it or write its parent directory. Check ownership and
permissions. Missing, unreadable, malformed or ambiguous configuration stops
admission. An administrator derives the pin from independently confirmed
material, never by accepting whatever key is currently in the database.

At startup and every authorization and pre-dispatch check, read fresh control
state and compare it with the database under the write lock. Require enabled
state, a single matching active key, its recomputed fingerprint and the same
installation and generation. Reject disagreement in either direction. Never
cache a restart-only snapshot or update the pin automatically. A process that
can only change SQLite cannot thereby enroll a different trusted signer.
This does not protect against a compromised executor bypassing its own checks
or tampering with nonce history.

Use a dedicated simulator account. The proposer has no shell access as that
account or control over its configuration, environment, binaries or database.
The normal run path must not accept key, database or trust-root overrides.
Keep an isolated test launcher with no normal-run switch to enter test mode.

## Review and signed bytes

A proposed `nightjar approve` reads the mission and home snapshot once,
validates them and evaluates the same policy as authorization. Show the
normalized action sequence, limits and budgets, executor, home and frame,
mission and policy digests, installation, full key ID and proposed lifetime.
Render authoritative fields with fixed labels. Treat all planner text as
untrusted. Show the description in a separate, quoted, single-line block
labeled “Untrusted proposal text”. Escape quotes, backslashes, newlines,
terminal controls, DEL, bidi controls and non-ASCII characters visibly.
Use a fixed confirmation prompt outside that block. Never interpret content
as terminal formatting or approval status. Escaping is display-only and must
leave signed bytes unchanged.

Require explicit human confirmation. Sign the reviewed in-memory values only.
If inputs change, restart review. No automatic approval from the planner,
service, Observatory or analytics tools.

Require three new fields inside the existing canonical signed payload:

| Field | Rule |
| --- | --- |
| `approval_version` | Exact string `nightjar-approval-v2` |
| `installation_id` | Canonical UUID matching the trusted local installation |
| `key_id` | Exactly 64 lowercase hex characters derived as above |

Keep all existing mission, policy, executor, home, frame, timestamp and nonce
bindings. Use a freshly generated nonce. Default to 120 seconds with a hard
maximum of 300 seconds. Preserve the current future-issuance allowance of
30 seconds and reject at or after expiry. A signed issuance time cannot
override the key's current status. Do not accept an embedded public key,
path, URL, algorithm choice, duplicate JSON key or unsigned routing field.

## Rotation and authorization share one commit order

Use a single local database in WAL mode. On every connection before any
transaction, verify WAL, set `PRAGMA synchronous=FULL` and read back `2`.
Initialize WAL only during provisioning. Fail closed on unexpected settings.
Use `isolation_level=None` with explicit SQL transaction control, explicitly
selecting legacy transaction control where Python exposes that option.
Use `BEGIN IMMEDIATE`, explicit `COMMIT` or `ROLLBACK`, bounded lock waits and
explicit close in all paths. Never hold a transaction across simulator I/O.
Durability assumes storage honors sync requests. FULL cannot prevent rollback
by file replacement.

Extend the local SQLite replay database. Keep the existing global nonce primary
key across rotations. Add installation metadata, an append-only key-change
history and a public-key table with a unique active-key constraint. Permit zero
active keys after revocation. Retired and revoked IDs can never become active
again. Record the validated key ID with each newly consumed nonce. Preserve
old nonce rows without manufacturing signer attribution.

| Administrative operation | Transaction result | Outstanding approvals |
| --- | --- | --- |
| Enroll A on a new installation | A active | Only A can be accepted |
| Rotate A to B | Retire A and activate B atomically | Deny A even before expiry |
| Revoke B on suspected exposure | Mark B revoked immediately upon commit, leaving no active key | Deny all new authorizations |
| Recover with C | Enroll a fresh, independently confirmed key | Only C can be accepted |

### Administrative update protocol

1. Serialize administrators with an independent local lock. Publish **stopped**
   in the protected launcher configuration under the admission lock before
   changing the database. Release admission after publishing the stop.
   Use durable atomic replacement, including flushing directory metadata where
   supported. Confirm the stop independently of database health. If publishing
   fails, block new and pending dispatch through the trusted supervisor and
   report failure. Preserve recovery. Do not claim successful revocation.
2. Under `BEGIN IMMEDIATE`, require the expected prior installation, generation
   and active key (or explicit absence). Reject stale updates. Apply the change,
   increment the generation and record old and new IDs, action, UTC time and
   operator reference in the same transaction. Roll back failed writes.
3. After confirmed commit, independently verify the result against the intended
   transition. Publish the new pin and generation while stopped. Enable only
   under the admission lock after explicit reconciliation with an active key. Revocation alone leaves
   admission stopped. Never wait for a replacement key before disabling a
   suspect one.

The control file and database do not commit atomically together. A crash,
failed rotation or uncertain commit must leave admission stopped until the
administrator reconciles both. Never restore an earlier enabled file to
resolve disagreement. During planned changes drain pending work first.

### Authorization and nonce reservation

For both dry-run and MAVSDK simulation, use one shared authorization operation:

1. Parse bounded inputs and check the version, installation and field shapes.
   Resolve the claimed key ID only against enrolled public keys. Recompute its
   fingerprint and verify the signature and bindings. Re-evaluate policy as in
   PR #29. Treat the claimed ID as untrusted until signature verification.
2. Hold the same admission lock used for stop publication. On the **same
   SQLite connection**, acquire `BEGIN IMMEDIATE`. Re-read the
   installation, launcher controls and active key. Require the same ID and
   exact public bytes used above. Recheck the time window with a fresh clock reading after lock
   acquisition. Insert the nonce and validated key ID, then commit. A separate
   status lookup followed by today's independently connected `consume()`
   would leave a race. Keep human prompts and simulator I/O outside the lock.
3. Deny on any missing, ambiguous or invalid state, lock timeout, replay or
   storage failure. Never auto-create an empty database during verification.
   Roll back uncommitted writes. An uncertain commit means no dispatch and
   the nonce may be spent. Preserve existing home checks and audit gates.
   Later failure never refunds an already committed nonce.

### Pending work and recovery

Nonce consumption reserves one use. It does not grant unconditional permission
to start later. Revocation committed before reservation prevents consumption.
If reservation wins, the nonce stays spent even if a later check refuses.

For MAVSDK simulation, connection and home checks can take time. Repeat the
control, installation, generation, exact key, reservation and time checks in
fresh short transactions immediately before **both** arm and takeoff, after
any intervening waits. Match the reservation to the same request in memory.
Do not consume again or permit resuming a stored reservation after restart.
A stop, expiry, key change or check failure before arm prevents arming. After
arm but before takeoff, suppress takeoff and use existing protected recovery.
Preserve cleanup for an uncertain arm acknowledgement. Once takeoff has been
attempted, never gate recovery or landing on a key, database or control file.

A database read alone leaves a check-to-send gap. The trusted launcher must
serialize each last check and command handoff with publication of the stop
using a shared local interprocess admission lock, independent of SQLite.
Acquire admission before SQLite, finish the transaction, then hand off the
command before releasing admission. Release before waiting for acknowledgement.
No queued command may cross that boundary later without a new check. If the
adapter cannot expose a bounded handoff, block integration until this contract
is testable. A stop that wins prevents the handoff. An already handed-off
command cannot be recalled. This is a dispatch guarantee, not a guarantee
about when the simulator responds. A stop must never wait on recovery.

## Evidence, migration and limits

- Log the verified key ID and installation with accepted authorizations.
  Use fixed, sanitized rejection summaries. Do not attribute a failed
  signature to the claimed signer. Keep existing refusal exit codes and
  best-effort ledger behavior. Never log passphrases, private keys, raw
  envelopes or nonces in audit events.
- Stop admission for upgrade. Keep a consistent, protected backup for
  investigation only. Never use a restored database as live authorization
  state. Every restore requires a fresh installation UUID, fresh key and new
  administrator pin. Keep old records offline. An in-place upgrade of the
  current database is distinct from restoration.
  Migrate existing nonce history transactionally and enroll explicitly.
  Require newly signed v2 approvals. Reject legacy envelopes for dispatch
  without fallback. Preserve old bundles and their public keys for offline
  review. Approval versioning is independent of the v1 audit chain.
- Update the acceptance harness and failure adapter together. Use an isolated
  installation with the same replay database across success and replay,
  even when audit directories differ. Keep ephemeral test signing keys in
  memory. Preserve only public verification material in the bundle.
- The simulator account can modify SQLite state. Compromise of that account,
  rollback to an old database, clock manipulation and theft of an unlocked
  signing key remain risks. After state loss or suspected rollback, quarantine
  the installation and provision a fresh UUID and key before resuming.
  An old database with a different key or generation fails the
  external pin check. Silent rollback within one generation can still erase
  spent nonces. A key-history checkpoint alone would not detect that loss.
  Independent nonce-state anchoring remains future work. No distributed revocation, hardware
  security module, multi-approver quorum or production assurance is claimed.

## Acceptance criteria before enabling normal use

| Test | Required result |
| --- | --- |
| Private file exists, unsafe permissions, wrong passphrase or cancelled review | No overwrite, approval or secret disclosure |
| Change ID, version, installation or a reviewed field after signing | Refused before nonce consumption |
| Unenrolled key, embedded key, legacy envelope or missing database | Refused with no fallback or automatic initialization |
| Valid signature over a policy violation | Refused with nonce unspent |
| Rotate A to B while A's approval is fresh | A refused, fresh B accepted exactly once |
| B signs an already consumed nonce from A | Replay refused across keys |
| Two independent connections race revoke and authorize in both orders | Only the transaction ordering described above is possible |
| Lock wait crosses expiry or storage fails | No dispatch |
| Revoke B, backdate an approval, then attempt re-enrollment of B | Both refused, fresh C required |
| Abort rotation before commit | A remains in SQLite, B is absent and admission stays stopped |
| Crash after commit before publishing the new pin | Startup and pending dispatch refuse until reconciled |
| Stop after nonce consumption during connection | No arm or takeoff, nonce remains spent |
| Revoke after arm before takeoff | No takeoff, protected recovery runs even if SQLite is unavailable |
| Race stop against each command handoff in both orders | No handoff after stop wins, no cancellation of recovery |
| Substitute an active key directly in SQLite at startup or during a run | Reject on independent pin mismatch |
| Restore a pre-revocation backup under the current pin | Refuse, require a new installation and key for restore |
| Supply escape sequences, bidi marks, line breaks and a fake approval in description | Inert single-line text, separate confirmation, unchanged signed bytes |
| Unexpected WAL or synchronous setting on a second connection | Refuse before writes, close handles even on errors |
| Export with unapproved encryption parameters | No private file published |
| Restore historical bundle for review | Old signature can be inspected without restoring authority |
| Run the three PX4 software cases | Check results separately from evidence completeness, verify chains and inspect replay ledger |

Implement in reviewable stages. First test the state transitions and transaction
ordering in isolation. Then introduce signed v2 bindings and the review tools.
Switch both run paths and the acceptance harness together after those tests pass.
Keep the current release behavior unchanged until cutover.

## References

- [NIST SP 800-57 Part 1 Rev. 5, general key management guidance](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
- [Ed25519 serialization in cryptography](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/)
- [SQLite synchronous settings and WAL durability](https://www.sqlite.org/pragma.html#pragma_synchronous)
