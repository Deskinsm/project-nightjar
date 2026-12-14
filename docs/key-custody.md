# Proposal 001 · Approval key custody and rotation

**Status — Phase 4C in-process model.** Single-host software simulation only.
[Supervised dry runs](#supervised-dry-runs) use the offline administrator's
registry and v2 reservations. The [in-process model](#supervised-in-process-simulation) uses the same checks. External dispatch remains disabled. See T5, T6 and T17 in the [threat model](threat-model.md).

## Decision for the first version

Use one enrolled Ed25519 approval key at a time per simulation installation.
A key change invalidates every outstanding approval from its predecessor. There
is no grace period. Re-reviewing a short-lived simulation approval is cheaper
than maintaining two simultaneous signing authorities. Keep retired public
keys for historical review. Never let historical verification dispatch a mission.

The former CLI let the caller select both a key and replay history.
Normal `run` now rejects `--public-key-file` and `--nonce-db`. The trusted
host owns the registry, expected pin, enabled session and policy.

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

1. [Offline key generation](#offline-key-generation) creates a fresh Ed25519
   key on the approver's account. Require encrypted PKCS#8 PEM and two matching
   passphrases of at least 12 characters on a private terminal. Never accept secrets
   from arguments, environment variables or mission files. Review the profile
   below before merging or using persistent keys. Reject any export outside it.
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

The [offline approval command](#offline-human-approval) reads the mission and home snapshot once,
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

1. For offline maintenance, keep the launcher disabled and workers drained.
   For online changes, first close admission through the Phase 4 supervisor
   described below. Emergency stop must bypass the administrative writer
   lock and SQLite. Serialize configuration writers with a bounded local
   interprocess lock. Publish **stopped** in the protected launcher configuration
   using durable atomic replacement, flushing directory metadata where supported.
   Confirm the stop independently of database health. If locking or publication
   fails, keep admission closed and report the incomplete update. Never report
   successful revocation on a timeout. Restart always begins closed.

2. Under `BEGIN IMMEDIATE`, require the expected prior installation, generation
   and active key (or explicit absence). Reject stale updates. Apply the change,
   increment the generation and record old and new IDs, action, UTC time and
   operator reference in the same transaction. Roll back failed writes.
3. After confirmed commit, independently verify the result against the intended
   transition. Publish the new pin and generation while stopped. Enable only
   after explicit reconciliation with an active key and a fresh administrator
   enable request. Revocation alone leaves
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
2. On the **same SQLite connection**, acquire `BEGIN IMMEDIATE`. Re-read the
   installation, launcher controls and active key. Require the same ID and
   exact public bytes used above. Recheck the time window with a fresh clock reading after lock
   acquisition. Apply the remaining-lifetime rule below before inserting
   the nonce and validated key ID, then commit. A separate
   status lookup followed by today's independently connected `consume()`
   would leave a race. Keep human prompts and simulator I/O outside the lock.
3. Deny on any missing, ambiguous or invalid state, lock timeout, replay or
   storage failure. Never auto-create an empty database during verification.
   Roll back uncommitted writes. An uncertain commit means no dispatch and
   the nonce may be spent. Preserve existing home checks and audit gates.
   Later failure never refunds an already committed nonce.

### Minimum remaining lifetime (Phase 2 rule, Phase 4 enforcement)

Choose expiry through dispatch. For MAVSDK simulation, require **more than
100 seconds** until signed expiry at the final check before insertion. Use
unrounded UTC and reject equality without spending the nonce. Dry-run has no
connection phase and requires only an unexpired approval. The signing tool
requires at least 120 seconds for MAVSDK. With the 120-second default the
reviewer has less than 20 seconds after signing to
reach reservation. Show this constraint before confirmation.

The model enforces a 100-second limit. External transport timing remains unmeasured.
The current waits for connection state, two home reads and armed telemetry
can total 90 seconds. Other calls have no demonstrated aggregate bound.
Start one monotonic deadline at the final reservation check, including commit,
setup, waits and handoffs. Require both elapsed time below 100 seconds and
UTC strictly before expiry at each handoff. Never extend the deadline on
retry or clock rollback. If setup stalls, discard pending requests and preserve
recovery. A committed nonce stays spent. Test the cap with injected delays
and validate it in software simulation before enabling this path.

### Pending work and recovery (Phase 4)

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

### Stop and command ordering (Phase 4)

The trusted supervisor exclusively owns the simulator command channel and
serializes stop and final handoff. Workers can submit requests but cannot
send directly, retain a dispatch permit or hold a lock needed to close
admission. The adapter must enforce this separation. No command may be
queued downstream for later unchecked delivery.

- On an authenticated stop, latch admission closed, invalidate outstanding
  requests and acknowledge closure **within two seconds** of supervisor
  receipt, even if a worker holds a database or file lock indefinitely.
  This is a proposed test target for a responsive supervisor. The stop path
  never waits for a worker, SQLite, configuration publication or recovery.
  Run blocking checks outside this path. Give stop priority over queued work.
- Bind check results to one request and the current admission epoch. Every
  stop invalidates that epoch, including pending enable requests. Serialize
  the final epoch, deadline and enabled checks with the bounded, nonblocking
  handoff in the supervisor. Discard stale results even after reopening.
  A handoff that already won cannot be recalled. Release control before
  waiting for acknowledgement. Recovery remains independent.
- Report admission closed, durable stop recorded and database revocation
  committed separately. If closure is unconfirmed at two seconds, report
  **stop unconfirmed**, prohibit automatic restart or re-enable and escalate
  to the operator. Never kill a process responsible for recovery. An
  unresponsive or compromised supervisor is outside this guarantee.
  After restart reconcile outstanding stop requests with the administrator
  before enabling, even if the file still says enabled.

Block online integration until these properties are demonstrated. Phase 1
supports offline registry operations only. It has no command channel.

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
  spent nonces. With a trustworthy clock, a replay still has to pass expiry
  and the remaining-lifetime rule. Signed lifetime is at most 300 seconds
  (default 120) from issuance. The 30-second future-issuance allowance means
  first acceptance can precede that timestamp by up to 30 seconds. These
  bounds do not hold under clock rollback. A key-history checkpoint alone
  cannot detect loss of nonce rows.
  Independent nonce-state anchoring remains future work. No distributed revocation, hardware
  security module, multi-approver quorum or production assurance is claimed.

## Acceptance criteria before enabling normal use

1. Offline registry, independent pin, rotation, recovery and durability.
2. Signed v2 verification and nonce transactions in isolation.
3. Key generation and human review tools.
4. Supervisor, both run paths, adapter and acceptance harness cutover.

Each row belongs to its earliest required phase. Repeat earlier tests at
cutover. Add the applicable interprocess lock and stop tests to the existing
`windows-audit` CI job alongside Linux coverage. Phase 1 needs no MAVSDK
adapter. Phase 4B cuts over dry runs first and disables ordinary MAVSDK dispatch during migration.

| Phase | Test | Required result |
| --- | --- | --- |
| 1 | Abort rotation before commit | A remains in SQLite, B is absent and admission stays stopped |
| 1 | Crash after commit before publishing the new pin | Registry remains disabled until reconciled |
| 1 | Substitute an active key directly in SQLite before opening the registry | Reject on independent pin mismatch |
| 1 | Restore a pre-revocation backup under the current pin | Refuse, require a new installation and key for restore |
| 1 | Unexpected WAL or synchronous setting on a second connection | Refuse before writes, close handles even on errors |
| 1 | Rotate, revoke, then try to enroll a retired or revoked key | Exactly one or zero active keys as intended, no reactivation |
| 1 | Contend for the administrator lock on Linux and Windows | Bounded timeout, no partial update, handles released |
| 2 | Change ID, version, installation or a reviewed field after signing | Refused before nonce consumption |
| 2 | Unenrolled key, embedded key, legacy envelope or missing database | Refused with no fallback or automatic initialization |
| 2 | Valid signature over a policy violation | Refused with nonce unspent |
| 2 | Rotate A to B while A's approval is fresh | A refused, fresh B accepted exactly once |
| 2 | B signs an already consumed nonce from A | Replay refused across keys |
| 2 | Two independent connections race revoke and authorize in both orders | Only the transaction ordering described above is possible |
| 2 | Lock wait crosses expiry or storage fails | No dispatch |
| 2 | Revoke B, backdate an approval, then attempt re-enrollment of B | Both refused, fresh C required |
| 2 | Restore historical bundle for review | Old signature can be inspected without restoring authority |
| 2 | Restore nonce history within a generation after expiry | Expired approval refused even if its nonce row is missing |
| 2 | Reserve with 99, 100 and 101 seconds left, including lock delay | First two refused unspent, last eligible if all other checks pass |
| 3 | Private file exists, unsafe permissions, wrong passphrase or cancelled review | No overwrite, approval or secret disclosure |
| 3 | Supply escape sequences, bidi marks, line breaks and a fake approval in description | Inert single-line text, separate confirmation, unchanged signed bytes |
| 3 | Export with unapproved encryption parameters | No private file published |
| 3 | Request a MAVSDK lifetime below 120 seconds | No approval issued |
| 4 | Stop after nonce consumption during connection | No arm or takeoff, nonce remains spent |
| 4 | Revoke after arm before takeoff | No takeoff, protected recovery runs even if SQLite is unavailable |
| 4 | Race stop against each command handoff in both orders | No handoff after stop wins, no cancellation of recovery |
| 4 | Run the three PX4 software cases | Check results separately from evidence completeness, verify chains and inspect replay ledger |
| 4 | Stall setup to the deadline or advance UTC to expiry after reservation | No new handoff, nonce spent, recovery available |
| 4 | Hold a worker lock indefinitely on Linux and Windows | Supervisor closes admission within two seconds, late results rejected even after re-enable |
| 4 | Lose supervisor acknowledgment or fail durable stop publication | Report actual partial state, no automatic reopening or recovery termination |

## References

- [NIST SP 800-57 Part 1 Rev. 5, general key management guidance](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
- [Ed25519 serialization in cryptography](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/)
- [SQLite synchronous settings and WAL durability](https://www.sqlite.org/pragma.html#pragma_synchronous)


## Installation purpose

Choose `dry-run` or `mavsdk-sim` explicitly at provisioning. Every key event
includes the original purpose in its history hash. Retain the complete
administrator pin independently. Verify purpose before enabling a host.
The signed executor must match the installation at reservation and every
subsequent handoff. Rotation, revocation and reconciliation keep the same
purpose. The v2 signed bytes and existing audit format are unchanged.

**Upgrade from an unbound registry.** Stop the old host and publish the
stop using its original software before upgrading. Retain its controls,
database, approvals, checkpoints and logs as offline evidence. Missing
purpose fails closed. Use fresh directories, an independent key and a new
installation UUID, then review and sign again. Never relabel existing rows,
reuse the old installation or migrate a pending revocation into a new host.

## Offline administrator API

Phase 1 provides `nightjar.key_registry.OfflineRegistry` for fresh, disposable
simulation installations. Drain workers and close admission before maintenance.

Prepare two separate absolute directories owned by the administrator with
mode 0700 on local POSIX storage. Use canonical paths under trusted ancestors.
Keep the control directory outside the simulator's writable tree. This phase
runs as one administrator and does not establish separate OS accounts.
Windows administration fails closed until ACL verification is implemented.
The administrator lock has a separate Windows contention test.

Given an Ed25519 public key and a full fingerprint independently confirmed
by the operator, the proposed lifecycle can be exercised as follows. The
caller supplies the paths, keys, confirmation strings and operator reference.

```python
from nightjar.key_registry import OfflineRegistry

registry = OfflineRegistry(admin_dir, state_dir / "registry.sqlite3")
first = registry.provision(key_a, purpose="dry-run", confirmed=confirmed_a, operator=operator)
registry.enable(first)
second = registry.rotate(first, key_b, confirmed=confirmed_b, operator=operator)
registry.enable(second)
revoked = registry.revoke(second, operator=operator)
assert registry.inspect() == revoked and revoked.key_id is None
```

Use `rotate(revoked, key_c, ...)` with a fresh key to recover. Every key
change leaves the registry stopped. Explicit enable only changes the offline
configuration. It grants no execution capability. Call `stop()` to disable
the registry without opening SQLite. `inspect(require_enabled=True)` checks
the pin and enabled flag at one instant. Never use it as an authorization
decision or cache the result.

The append-only event table represents both history and key state. The last
event selects one active key or none. Enrolled fingerprints remain unique.
The administrator pin commits to the entire ordered event history as well as
the installation UUID, immutable purpose, generation and selected key. It does not cover nonce
rows. This phase creates a fresh nonce table and performs no legacy migration.

If a change raises, keep the launcher disabled. Inspect `pending()` and compare
the intended installation, generation and key with the administrator's change
record. When independently confirmed, call `reconcile(expected_target)`.
This can finish the pinned operation from its exact prior state or confirm its
already committed result. It cannot cancel a pending revocation. A mismatch
requires investigation. Never use reconciliation to accept a restored backup.
Incomplete initial provisioning or suspected rollback requires quarantine and
fresh provisioning with new paths, installation and key. Do not delete the
control file to bypass a mismatch.

### Interruption and restore boundaries

Keep the launcher disabled and workers drained before any change. Under
the administrator lock, verify the control file and expected pin first.
For revocation, publish the stop and intent **before opening SQLite**.
A busy database leaves a pending revocation that can be reconciled once
the writer exits. A history mismatch keeps the registry stopped and requires
investigation. Planned rotation checks history and key uniqueness inside
SQLite before publishing intent, so a rejected replacement can leave the
old key enabled. Failure before control publication cannot confirm a stop.
Keep the launcher disabled until the outcome is established.

The first durable control replacement publishes stopped state and the intent
together. Until SQLite commits, `control.json` is the **only durable record**
of a pending revocation. Restoring an earlier enabled control file in that
window can silently undo it while the old database still matches. Never
restore administrator-directory backups to live use. Treat suspected control
rollback as state loss and provision a fresh installation and key.

A pending rotation can only roll forward. If the intended replacement is
wrong, finish the pinned transition while stopped, then replace that key
before enabling. The offline `stop()` call needs a readable control file and
the administrator lock. A failed call cannot confirm closure. Phase 4 must
treat unreadable control state as stopped and provide independent supervision.

Registry enrollment, rotation and history reads use PyNaCl's libsodium
[Ed25519 point validation](https://doc.libsodium.org/advanced/point-arithmetic)
before accepting a fingerprint. Use the bundled, full libsodium build from
PyNaCl 1.6.2 or later. Do not substitute a minimal or outdated system build.


## Isolated v2 reservation

`nightjar.registry_approval.reserve_approval` accepts an administrator-configured
`OfflineRegistry`, up to 8192 bytes of UTF-8 envelope JSON in `data`, a validated
`mission`, trusted policy `limits` and an `expected_executor`. Use fresh disposable
POSIX state under the same administrator account as Phase 1. Keep the state
directory private and stable. Never select it from a proposal.

The signed key ID binds one enrollment because keys cannot be reused.
Generation and history come from the independent administrator pin. After
preflight, the operation retakes the administrator lock before acquiring
the SQLite writer lock on the same connection. Both locks cover the final
control, pin, key and clock checks and nonce insertion through commit.
A revocation that wins first blocks reservation. A reservation that wins
first stays spent. No request is queued or dispatched by either outcome.

Success returns the validated payload after commit. Treat every exception
as refusal, including storage and lock errors. Do not retry an uncertain
commit automatically. This API cannot detect silent replay-state rollback
within a generation. Never restore live authority from a backup.

For offline review, `inspect_signature(data, archived_key)` checks the v2
signature and fingerprint against a separately retained public key. It
returns nothing and ignores current enrollment, policy and time. Keep
legacy evidence with its original verifier.


## Offline key generation

On a private POSIX account, install the optional provider from the repository
root. Use a local filesystem with ordinary POSIX ownership and permissions.
Keep the parent directory separate from repositories, evidence, logs,
synchronized folders and the simulator account.

```sh
python -m pip install -e '.[keygen]'
mkdir -m 700 "$HOME/nightjar-keys"
nightjar keygen --output-dir "$HOME/nightjar-keys/reviewer-01"
```

Use a long, unique passphrase of at least 12 Unicode code points. Enter it
twice without echo. Whitespace-only input is rejected. Spaces in a valid
passphrase are preserved exactly when encoding it as UTF-8.
There is no recovery service. The destination must be new, absolute and
free of symlinks. Its parent must be owned by the caller and private.
The command checks each directory through an open descriptor, refuses
Git worktrees with a .git marker and creates the bundle with mode 0700.
Both files are created exclusively with mode 0600. The encrypted private
file and its directory entry are synced before the public file is created.
Wait for a successful exit and fingerprint before sharing. A failed or interrupted
write can leave an incomplete directory. Quarantine it and start with a
new name. Never enroll a key from a failed run. Windows fails closed
until access control checks are available.

Keep encrypted `private.pem` on the approver account. Only transfer the
SubjectPublicKeyInfo `public.pem` and confirm the full printed fingerprint
separately. Generation never enrolls a key, signs an approval or authorizes
a run. The acceptance harness continues to use separate disposable keys.

### Encryption profile for review

PBES2 with scrypt (N = 131072, r = 8, p = 1, 16 random salt bytes) and
AES-256-CBC (16 random IV bytes). This uses the 128 MiB setting from
[OWASP's scrypt guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#scrypt)
as a work-factor reference. The optional PyCryptodomex provider exposes
these parameters explicitly. An earlier cryptography 49.0.0 default export
used 2048 PBKDF2 iterations. The default is implementation dependent.

Before creating the bundle, reconstruct the expected DER with the exported
salt, IV and ciphertext, require exact equality, then load the encrypted
PEM independently with cryptography and compare the raw public keys.
CBC does not authenticate the file. Protect the directory and independently
check the expected fingerprint before future signing. Python cannot guarantee
erasure of secrets in memory. A compromised approver account is out of scope.

Three ephemeral trials on a Linux AMD EPYC 9V74 worker with Python 3.12,
PyCryptodomex 3.24.2 and cryptography 49.0.0 took 0.31–0.58 seconds for
encrypted DER export and 0.34–0.39 seconds for decryption plus public-key
comparison. These are local measurements. Unsupported profiles or providers
must fail without reducing the work factor.


## Offline human approval

Use the same POSIX environment and `keygen` extra as [offline key generation](#offline-key-generation).
Each host accepts v2 approvals for its own executor only. Do not convert envelopes or remove fields.
The command has no access requirement for the administrator account or
registry. Signing does not reserve a nonce or contact a simulator.

Obtain the installation UUID and full expected key fingerprint independently
from the administrator. Set `INSTALLATION_ID` and `KEY_ID` to those public values.
For the in-process model use the synthetic snapshot below. The example assumes
the snapshot is at `$HOME/home.json` and the key is from the example above.

```sh
mkdir -m 700 "$HOME/nightjar-approvals"
nightjar approve missions/mavsdk_simulation_mission.json \
  --home "$HOME/home.json" --executor mavsdk-sim \
  --installation-id "$INSTALLATION_ID" --key-id "$KEY_ID" \
  --private-key "$HOME/nightjar-keys/reviewer-01/private.pem" \
  --output "$HOME/nightjar-approvals/review-01.json"
```

1. Supply a mission with a stable mission ID and a home snapshot with explicit
   telemetry source. Both must be regular UTF-8 JSON files up to 64 KiB with
   unique field names. The source label alone cannot prove provenance or
   freshness. The offline tool cannot check live home. The review displays
   the reported capture time in UTC and its age against the reviewer's clock.
   Future times trigger a warning. Invalid or timezone-free times display as
   unknown. This advisory metadata is unsigned and does not affect the v2
   home hash. Cancel and obtain a fresh snapshot if uncertain.
2. Enter the passphrase on a private terminal. The command checks the
   encryption profile before decryption and compares the resulting fingerprint
   to the expected value. A matching key might already be retired. Only the
   registry can establish current authority.
3. Read the normalized actions, budgets, coordinates, executor and digests.
   Treat the description as an untrusted claim. It is quoted and escaped
   for display only. Check the installation and full key ID.
4. Press Enter to cancel. Only exact `APPROVE` signs. The tool checks file
   metadata again and signs the reviewed in-memory values. A detected change
   requires a new review. The lifetime starts at confirmation, rounded down
   to the whole second. A fresh nonce is generated for every proposal.
5. Protect the resulting file like a short-lived credential. Use a new absolute
   path under a private directory outside Git. Existing files are never replaced.
   An interruption during output can leave a usable signature. Quarantine
   uncertain output and account for its lifetime before issuing another.

The default is 120 seconds. Use `--ttl-seconds` for 1–300 seconds with
`dry-run`, or 120–300 with `mavsdk-sim`. The latter only supports takeoff,
hold and land. At the default, **less than 20 seconds** are available to
reserve a MAVSDK simulation approval. The command reports both UTC deadlines.
Phase 4 must enforce dispatch timing and replace the old authorization path.


## Isolated admission supervisor

`nightjar.supervisor.Supervisor` is a single-host concurrency model. It has
no listener, CLI, simulator adapter or execution authority. Use disposable
state. The dry-run host below extends this model. The trusted host owns the
only supervisor instance and authenticates administrative requests before
calling it. Never expose the object or its methods to workers. Authentication,
process isolation and exclusive command-channel ownership still need
integration tests before cutover.

### Stop and restart

1. Call `stop()` immediately. Inspect the returned report's `closed` flag.
   A stop marker gives waiting stops priority over ordinary work. The gate
   protects only in-memory transitions. Closing discards the current session
   and pending check, even during an enable attempt. The two-second target
   assumes a responsive local process. It excludes transport and persistence.
2. A missing reply or `stop unconfirmed` requires operator escalation. Never
   infer closure from a timeout or automatically restart. A timed-out gate
   leaves a marker that prevents this instance from admitting further checks.
   A lost reply cannot be reconstructed from a database or a copied report.
   Leave recovery running independently.
3. After confirmed closure, separately call `publish_stop(report)` to record
   the durable stop using the administrator controls. This step can block.
   A busy manager or failed write leaves durability unconfirmed. Investigate
   and retry with the current receipt. A newer stop supersedes older receipts.
   Reports describe the operation at the time it completed. Never interpret
   a saved receipt as current registry status or proof of key revocation.
   The separate registry revoke operation owns the database outcome.
4. On startup or restart, begin closed even if controls say enabled. Obtain a
   fresh stop and durable receipt. With workers drained, reconcile controls,
   outstanding stops and the expected pin with the administrator. Require a
   fresh administrator request to enable the registry. Then call
   `enable(saved, expected_pin)`. This checks current enabled state and the
   independent pin outside the gate, then checks receipt identity again
   inside it. Failure, a stale result or an exception leaves admission closed.
   The supervisor never writes enabled state.

### Registry changes during admission

Each registry enable writes a fresh UUID to the protected control file,
including when re-enabling the same key. Earlier control files still load.
The supervisor requires a fresh enable before it can use one. The UUID is
local control metadata and leaves approval bytes and the database unchanged.

Before admission and again before a successful synthetic handoff, the
supervisor checks enabled state, the complete pin against SQLite and the
enable UUID. A mismatch, timeout or unreadable state invalidates the current
session and pending work. Restoring access alone cannot reopen it. A late
read from an old session cannot close or authorize a newer session.

The registry writer lock spans verification through the in-memory decision.
All blocking reads happen outside the supervisor gate. Cooperating direct
registry stops and revocations take effect at the next check. An operation
that won the lock first can finish its decision. For immediate closure call
`Supervisor.stop()` first. It takes neither the registry lock nor SQLite.
There is no background watcher or protection against restored control files.

### Synthetic handoff only

The trusted host keeps the saved receipt as the session identity. Supply it
to `begin_check` with absolute monotonic and UTC cutoffs. A single outstanding
check is allowed. A stalled check requires completion or stop before another
can begin. Workers receive only a random correlation ID. The trusted host
calls `finish_check` with the matching ID and a validated result. A failed
result consumes the slot. A late, duplicate, expired or superseded result
cannot increment the synthetic handoff counter. A stop cannot undo an
increment that already won. No permit is returned or queued for later use.

## Supervised dry runs

Use a disposable POSIX installation with one trusted account. All processes
running as that account are trusted. The local socket provides no isolation
against account compromise. The CLI accepts only a proposal and an approval
for dry runs. It cannot enable, stop or administer the host. There is no
auto-start or fallback to v1. Windows and ordinary MAVSDK runs fail closed.

Create `.nightjar` with mode 0700 in the effective user's account home
(from the system password database). Use a local filesystem outside Git
with trusted ancestors and no symlinks. The fixed name is `dry-run.sock`.
An existing socket blocks startup. Investigate stale sockets with all hosts
stopped. Never remove another listener's socket. If binding reports a path
too long, use an account with a shorter home directory. The limit applies
to the encoded path including the socket name. Changing `HOME` has no effect.

Both ends check the peer's effective user ID on Linux and on runtimes with
`getpeereid()`. A mismatch or credential read failure closes the connection
before processing a proposal. Other POSIX systems rely on directory protections.
Keep owner-only permissions on every platform.

In a trusted Python process use the provisioned `registry` above and the
independently retained active `expected_pin`. Follow the stop and restart
procedure above, including a new explicit operator decision before enable.

```python
from nightjar.supervised_run import DryRunHost, listener

host = DryRunHost(registry)
saved = host.publish_stop(host.stop())
if not saved.durable:
    raise RuntimeError("Reconcile the stop before continuing")
```

After reconciling and authorizing a fresh session, serve one request.
Keep `host.stop()` available to the trusted controller on a separate thread
during service. A stop closes admission even when the listener is waiting.
Close the listener before changing sessions.

```python
registry.enable(expected_pin)
if not host.enable(saved, expected_pin):
    raise RuntimeError("Admission closed")
try:
    with listener(host, saved) as serve:
        serve()
finally:
    receipt = host.publish_stop(host.stop())
    if not receipt.durable:
        raise RuntimeError("Stop publication unconfirmed")
```

From a second terminal, submit the signed proposal while the host listens.

```sh
nightjar run missions/example_mission.json --executor dry-run --approval-file approval.json
```

The host reads at most 64 KiB of mission data and 8 KiB of approval plus a
four-byte big-endian mission length. It parses both independently, verifies
the signature and bindings, and spends the nonce under the original pin and
enable UUID. Before admitting the dry run it checks the committed row, fresh
registry session, pending request, stop state and both deadlines. The gate
covers only the in-memory decision. Audit writes for an admitted simulation
can finish after a stop. A concurrent stop can leave a spent nonce without
admission. Never refund it. A missing reply after submission means unknown
outcome (exit 5). Inspect host evidence and obtain a fresh approval as needed.

### Recovering from admission_closed

For exit 4, check the host ledger. If it reports `admission_closed`
(“Supervised admission unavailable”), check the stop state, registry pin and
peer identity. Each listener captures one session. A registry stop followed
by re-enable, even with the same key, invalidates that session. Close the old
listener and repeat the stop, durable publication and explicit enable steps
above with the independently confirmed pin. Start a new listener using the
fresh receipt. The same host process can be reused. Restarting the process
alone never reopens admission. Check for a spent nonce before resubmitting.

Registry lock contention of about one second can invalidate the session.
Drain requests before maintenance and repeat stop, publication and explicit
enable after a session closes.

## Supervised in-process simulation

Use a **dedicated disposable installation** with its own registry and key.
The signed v2 executor is `mavsdk-sim`. The CLI also requires `--in-process`.
Neither changing the flag nor editing the envelope can transfer authority.
Earlier v2 `mavsdk` signatures remain inspectable offline. Obtain a fresh
approval for the model. Keep that old name archive-only in v2, including
when adding a future external adapter. Use a distinct signed identity and
separate installation for any future transport. The model has a synthetic
home and issues no external commands.

**One purpose and one active host session per installation.** Provision
the model with `purpose="mavsdk-sim"` in place of the dry-run example.
A host for another purpose cannot enable. A stop or fresh registry enable
still invalidates an existing session. Use separate registries, control
directories and keys for the two hosts. A registry cannot detect reuse of
its key in a different installation.

The v1 `verify_and_consume_approval` and `SQLiteNonceStore` helpers remain
for compatibility tests only. They do not authorize dispatch.

1. Follow the administrator setup above. Generate the model snapshot in a
   fresh file before [human review](#offline-human-approval).

   ```python
   from pathlib import Path
   from nightjar.simulation import simulation_home

   with (Path.home() / "home.json").open("x", encoding="utf-8") as output:
       output.write(simulation_home().model_dump_json())
   ```

2. Follow the [dry-run host procedure](#supervised-dry-runs) with this
   host constructor. Keep the same stop, publish, independent pin check,
   explicit enable and listener lifecycle. Use one host per installation.
   The socket is `.nightjar/simulation.sock` under the account home.

   ```python
   from nightjar.mavsdk_executor import SimulationHost
   from nightjar.supervised_run import listener

   host = SimulationHost(registry)
   ```

3. Sign the example using the human review procedure. While the host
   listens, submit from a second terminal.

   ```sh
   nightjar run missions/mavsdk_simulation_mission.json --executor mavsdk-sim --in-process \
     --approval-file "$HOME/nightjar-approvals/review-01.json"
   ```

4. Inspect the host lifecycle file for `simulation_only: true` and
   `memory://nightjar` on `mission_started`. Exit 4 can occur after nonce
   consumption. Inspect `rejections.jsonl` and any `mission_failed` record.
   Exit 5 includes lost responses, execution and audit errors. Home failures
   use 6 or 7. A committed nonce remains spent in every case. Unexpected
   host exceptions propagate after cleanup. Reconcile before restarting.

### Ordering and limits

One slot stays occupied through recovery, including when an administrator
opens a new session. Stop takes no slot or registry lock. It prevents later
admission and leaves previously committed transitions intact. Allow cleanup
to finish. A separate durable stop and revocation remain necessary.

The monotonic budget starts before reservation, so registry waits and commit
count against the 100 seconds. Setup waits share the remaining budget. At
each of the two model transitions, the host checks the exact pending request,
committed row, active pin, enable UUID, UTC expiry and monotonic cutoff. A
state assignment occurs inside the gate with no I/O or await. Acknowledgement
and telemetry waits occur outside. Losing an acknowledgement leaves the
existing recovery path responsible for cleanup. Landing and recovery do
not consult the registry. A stop after the second transition allows the
approved model sequence to complete. A blocked audit write can delay a
worker but cannot extend admission or hold the stop gate.

The old v1 executor API and dispatch scripts have been retired. This test
model cannot establish ordering at an asynchronous SDK or PX4 boundary.
Before enabling that transport, demonstrate bounded handoff, exclusion of
queued stale work, independent recovery and stop latency at the actual
boundary. Phase 4D still needs fresh acceptance evidence.
