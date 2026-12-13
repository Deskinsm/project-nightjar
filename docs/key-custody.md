# Proposal 001 · Approval key custody and rotation

**Status — proposed for review.** Single-host software simulation only. No commands
or formats below are available yet. This addresses T4–T6 and T17 in the
[threat model](threat-model.md). The baseline is `a51a8ef`.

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
   approver's account. Write encrypted PKCS#8 PEM with the existing cryptography
   library's `BestAvailableEncryption`. Prompt twice on a private terminal.
   Reject empty or mismatched passphrases and noninteractive use. Never accept
   secrets from arguments, environment variables or mission files.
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

The simulator's trusted launcher pins the installation UUID and absolute state
path outside the request. Use a protected local directory and a dedicated
simulator OS account. The proposer must have neither shell access as that
account nor control over its configuration, environment, binaries or database.
The normal run path must not accept key, database or trust-root overrides.
Keep an isolated test launcher for synthetic acceptance runs, with no switch
on the normal run path to enter test mode.

## Review and signed bytes

A proposed `nightjar approve` reads the mission and home snapshot once,
validates them and evaluates the same policy as authorization. Show the
normalized action sequence, limits and budgets, executor, home and frame,
mission and policy digests, installation, full key ID and proposed lifetime.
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

Require the administrator's expected current key ID for replacement or
revocation. Refuse a stale update. Record old and new IDs, action, UTC time
and operator reference in the same transaction. If planned rotation fails,
roll back the entire change. During suspected compromise stop dispatch first.
Keep it stopped if revocation cannot commit. Do not wait for a replacement
key to disable a suspect one.

For both dry-run and MAVSDK simulation, use one shared authorization operation:

1. Parse bounded inputs and check the version, installation and field shapes.
   Resolve the claimed key ID only against enrolled public keys. Recompute its
   fingerprint and verify the signature and bindings. Re-evaluate policy as in
   PR #29. Treat the claimed ID as untrusted until signature verification.
2. On the **same SQLite connection**, acquire `BEGIN IMMEDIATE`. Re-read the
   installation and active key. Require the same ID and exact public bytes
   used above. Recheck the time window with a fresh clock reading after lock
   acquisition. Insert the nonce and validated key ID, then commit. A separate
   status lookup followed by today's independently connected `consume()`
   would leave a race. Keep human prompts and simulator I/O outside the lock.
3. Deny on any missing, ambiguous or invalid state, lock timeout, replay or
   storage failure. Never auto-create an empty database during verification.
   Roll back uncommitted writes. An uncertain commit means no dispatch and
   the nonce may be spent. Preserve existing home checks and audit gates.
   Later failure never refunds an already committed nonce.

**Revocation takes effect at commit.** If revocation commits first, the old
approval fails without spending its nonce. If authorization commits first,
the operation is already authorized even if execution has not started.
Rotation does not cancel it or interrupt recovery. Stop admission and drain
pending work before planned maintenance. This is not an emergency stop.

## Evidence, migration and limits

- Log the verified key ID and installation with accepted authorizations.
  Use fixed, sanitized rejection summaries. Do not attribute a failed
  signature to the claimed signer. Keep existing refusal exit codes and
  best-effort ledger behavior. Never log passphrases, private keys, raw
  envelopes or nonces in audit events.
- Stop admission for upgrade. Back up state under the same protections.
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
  A UUID alone cannot detect rollback. No distributed revocation, hardware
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
| Fail halfway through planned rotation | A remains active and B is absent |
| Restore historical bundle for review | Old signature can be inspected without restoring authority |
| Run the three PX4 software cases | Check results separately from evidence completeness, verify chains and inspect replay ledger |

Implement in reviewable stages. First test the state transitions and transaction
ordering in isolation. Then introduce signed v2 bindings and the review tools.
Switch both run paths and the acceptance harness together after those tests pass.
Keep the current release behavior unchanged until cutover.

## References

- [NIST SP 800-57 Part 1 Rev. 5, general key management guidance](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
- [Ed25519 serialization in cryptography](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/)
