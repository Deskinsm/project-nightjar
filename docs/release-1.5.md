# Nightjar 1.5 simulation release checklist

**Hold publication.** The merged model has passed CI. External simulator
ordering, PX4 software acceptance and final review remain open. Keep
external dispatch disabled. [Decision 0001](decisions/0001-block-external-px4-transport.md)
blocks the current external PX4 proposal, so the two external simulator items
below cannot be closed today. They remain required. Historical `v1.0.0-sim` results apply only to
that release.

[Release checklist](#release-checklist) · [Review history](#review-history) ·
[Reproduce the model evidence](#reproduce-the-model-evidence)

## Release checklist

Bump the package version from `0.1.1` to the approved release version
before selecting the final candidate. The bump changes the commit and
requires a fresh run of every check, including evidence collection.

Copy this checklist into the release review outside the candidate tree.
Record the full merged commit, reviewer, UTC date, result and evidence link
for each item. Leave missing or ambiguous evidence open. If the candidate
changes, review the diff and repeat the checks against the new revision.

- [ ] **Independent human sign-off.** Have an independent human reviewer
  reconcile the [review history](#review-history)
  with the candidate, including every follow-up diff and
  [open review gap](#open-review-gaps). Record how each
  finding was resolved and who checked it. Rehearse the
  [upgrade procedure](key-custody.md#installation-purpose) with disposable
  data. Confirm the old installation stays stopped, its evidence is retained
  offline, and missing purpose or a mismatched host fails closed. Verify
  fresh directories, installation ID, key, independent pin and approvals.
  Retain the [migration evidence](#migration-evidence) with the review record.
- [ ] **External simulator boundary.** Review [lab isolation](simulation-readiness.md) and
  [retain each rehearsal](simulation-readiness.md#retain-and-verify-a-rehearsal), then apply the
  [acceptance criteria](simulator-boundary.md) before enabling external
  dispatch. Retain predeclared limits, clock uncertainty and independent
  traces for both stop orderings, stale queued work and independent recovery.
  A model pass cannot close this item.
  **Blocked** by [Decision 0001](decisions/0001-block-external-px4-transport.md):
  no reviewed transport can meet the strict stop rule. The block is not a
  waiver and does not close this item.
- [ ] **Supervised PX4 software acceptance.** After the boundary review,
  collect fresh success, replay rejection, interruption and recovery runs.
  Have an independent reviewer reconcile each simulator trace with host
  decisions, reservation deltas, logs and final state. Retain failed trials.
  **Blocked** until the external simulator boundary item can be closed.
- [ ] **Validation service resource limits.** Required for publication.
  Confirm the candidate enforces the 10-second request deadline, the
  20-second response-write deadline, the 16-connection cap and the 64 KiB
  body limit, and that their regression tests pass. An accepted risk cannot
  close this item. The AI review of #55 was static and followed the merge.
  See the [open review gaps](#open-review-gaps). Windows CI does not run the
  service tests. See T15 in the [threat model](threat-model.md).
- [ ] **Merged revision and publication.** Repeat the [checks below](#reproduce-the-model-evidence)
  and external checks on the final merged revision. Record CI links,
  dependency versions, skips and both transport results. Check the distribution
  name and version in the built package against the approved release metadata.
  Verify the proposed tag resolves to the reviewed commit and independently
  compare the staged attachments to retained digests before publication.

Physical aircraft, hardware tests and other domains are outside this release.

## Migration evidence

Keep a private rehearsal record outside the release bundle. Retain these
artifacts with the source and destination revisions and installation IDs.

- The old host’s durable stop result and archived `control.json` showing
  `enabled: false`. Record the old pin from the original software when
  available. The pin returned by `inspect()` alone cannot establish stop state.
- SHA-256 digests of the archived old controls, database, approvals,
  checkpoints and logs. Keep the digest list separately from the archive.
- The new pin JSON showing its purpose, installation ID and key ID.
  Compare it with the independently retained administrator pin.
- Separate refusal outputs for missing purpose and a mismatched host.
  Include corresponding ledger entries when emitted. For refusals before
  request handling, record the failing step and error. An absent ledger
  entry alone cannot demonstrate refusal.

### Rehearse the registry upgrade offline

Use a full, clean POSIX Git checkout with the editable development install
[described below](#reproduce-the-model-evidence). The runner reads the last
pre-purpose source at [`f23986a`](https://github.com/Deskinsm/project-nightjar/commit/f23986ac6c1b7373b8a4b11c010f4af665ceebec)
from local Git history and checks a pinned digest before importing it in
a separate interpreter. Both revisions use the current Python dependencies.
No operator paths, keys, simulator connection or external service are needed.

Choose a new directory under trusted private storage outside the checkout.
The registry rejects unsafe writable ancestors.

```sh
python -m scripts.migration_rehearsal "$HOME/nightjar-rehearsal"
python -m json.tool "$HOME/nightjar-rehearsal/report.json"
```

- Keep `private/` offline. It contains the original stopped synthetic control
  file, administrator lock file and SQLite database. These can reveal local paths.
  Never attach the whole output directory.
  The fixture creates no old missions, approvals,
  audit logs or checkpoints. Retain those separately for a real archive.
- Inspect `report.json` for both commit IDs, separate installation and key IDs,
  the new purpose and pin, and the refusal results. Independently compare its
  three SHA-256 entries with the archived files and retain the report digest
  separately. A missing report or nonzero exit means the run is incomplete.
  Use a new directory for another attempt.
- Check `old_stop` against the original control file. The legacy host reports
  `closed` and `durable` from its stop receipt and reads `enabled` from disk.
  The runner requires the exact archive layout and matching file hashes
  before and after the upgrade checks. This comparison covers names, types
  and contents at those two points. It cannot rule out transient edits.
- The old dry-run host must enable and publish a durable stop. The current
  registry must reject its unbound control file. On a fresh simulation
  registry the dry-run host must refuse enablement and the simulation host
  must accept it. Both decisions occur before request handling, so no refusal
  ledger is expected. The runner checks a fresh synthetic signature without
  submitting it. It performs zero handoffs and discards the new registry.

This rehearsal supports human review. It cannot establish independent pin
custody, human approval, external simulator behavior or release sign-off.

## Review history

**Every review below was written by an AI assistant at the project owner’s
request. None is an independent human review, and none satisfies the human
sign-off required above.**

### Reviews of #33 to #48

Claude wrote these reviews. The owner’s GitHub account (`Deskinsm`) posted
them, so GitHub displays that account as the author.

Baseline [`efea447`](https://github.com/Deskinsm/project-nightjar/commit/efea447ae7ce20f3b5d263d218560cdc4f838e75)
merged #43. [All six CI jobs passed](https://github.com/Deskinsm/project-nightjar/actions/runs/49223745886).
Python 3.12 reported 395 passes and two skips. All 15 Node tests passed.
The Windows job runs a subset. The package version at this baseline is
`0.1.1`. These counts describe the baseline only.

Each PR link opens the latest review comment used in this audit. The middle
column names the commit discussed in that comment. The last column compares
it with the PR head at merge. A matching revision establishes review coverage
for that change alone. The #44 review also read the five follow-up diffs
for #33 to #43.

| Review and scope | Reviewed | PR head and follow-up |
| --- | --- | --- |
| [#33](https://github.com/Deskinsm/project-nightjar/pull/33#pullrequestreview-6320725262) Registry and revocation | `075c057` | [`b37f7d9`](https://github.com/Deskinsm/project-nightjar/compare/075c057..b37f7d9) Revocation intent before SQLite access, key checks and database path validation. Canonical database path checks moved from construction to use. #35 retested the locked-database revocation case. |
| [#34](https://github.com/Deskinsm/project-nightjar/pull/34#pullrequestreview-6320725311) Key validation | `07b0f9d` | [`991a266`](https://github.com/Deskinsm/project-nightjar/compare/07b0f9d..991a266) Unavailable PyNaCl bindings cause refusal. The diagnostic `Invalid Ed25519 public point` also covers this installation failure. |
| [#35](https://github.com/Deskinsm/project-nightjar/pull/35#pullrequestreview-6320953701) Reservation and replay | `be8dcd2` | Same revision |
| [#36](https://github.com/Deskinsm/project-nightjar/pull/36#pullrequestreview-6321218148) Key generation | `5fe6749` | [`f856fe6`](https://github.com/Deskinsm/project-nightjar/compare/5fe6749..f856fe6) Passphrase minimum and private key write ordering. |
| [#37](https://github.com/Deskinsm/project-nightjar/pull/37#pullrequestreview-6321496905) Human review | `9a2486c` | [`ec50d70`](https://github.com/Deskinsm/project-nightjar/compare/9a2486c..ec50d70) Home capture age display and minimum approval lifetime. |
| [#38](https://github.com/Deskinsm/project-nightjar/pull/38#pullrequestreview-6321826210) Stop and session checks | `d2ed477` | Same revision |
| [#39](https://github.com/Deskinsm/project-nightjar/pull/39#pullrequestreview-6322488597) Local host and client | `6670c0c` | Same revision |
| [#40](https://github.com/Deskinsm/project-nightjar/pull/40#pullrequestreview-6322930772) In-process model | `a82cb02` | Same revision |
| [#41](https://github.com/Deskinsm/project-nightjar/pull/41#pullrequestreview-6324723571) Installation purpose | `2aac26a` | Same revision |
| [#42](https://github.com/Deskinsm/project-nightjar/pull/42#pullrequestreview-6325164882) Evidence provenance | `bdd6b2b` | Same revision |
| [#43](https://github.com/Deskinsm/project-nightjar/pull/43#pullrequestreview-6325345110) Simulator criteria | `780d723` | [`702dcee`](https://github.com/Deskinsm/project-nightjar/compare/780d723..702dcee) Stale confirmation and lock-held tests, plus the test map. |
| [#44](https://github.com/Deskinsm/project-nightjar/pull/44#pullrequestreview-6336179117) Release audit | `5228016` | [`1491e9e`](https://github.com/Deskinsm/project-nightjar/compare/5228016..1491e9e) AI review attribution, human sign-off wording and migration evidence list. No recorded review. |
| [#45](https://github.com/Deskinsm/project-nightjar/pull/45#pullrequestreview-6336991254) Migration rehearsal | `baa929e` | [`cf8d214`](https://github.com/Deskinsm/project-nightjar/compare/baa929e..cf8d214) Observed legacy stop and full archive layout checks. No recorded review. The #46 reviews ran the updated rehearsal. |
| [#46](https://github.com/Deskinsm/project-nightjar/pull/46#pullrequestreview-6341452972) Offline evidence verifier | `677f718` | Same revision |
| [#47](https://github.com/Deskinsm/project-nightjar/pull/47#pullrequestreview-6380339586) Lab readiness check | `c7598c4` | Same revision |
| [#48](https://github.com/Deskinsm/project-nightjar/pull/48#pullrequestreview-6398293643) Lab rehearsal records | `8ec5877` | Same revision |

### Reviews of #49 to #55

**GitHub holds no review of these changes.** Claude and ChatGPT, both AI
assistants, gave the verdicts below to the owner in chat. The table records
what was reported. It is not a substitute for the reviews themselves.
Each PR merged at the listed head.

| PR and scope | PR head | AI review reported to the owner |
| --- | --- | --- |
| [#49](https://github.com/Deskinsm/project-nightjar/pull/49) Terminal output escaping | `37e82e4` | None recorded |
| [#50](https://github.com/Deskinsm/project-nightjar/pull/50) Oversized final audit record | `1f5c7e9` | Claude, same revision. No important findings. |
| [#51](https://github.com/Deskinsm/project-nightjar/pull/51) JSON decoder limits in the service | `d7da493` | Claude, same revision. No important findings. |
| [#52](https://github.com/Deskinsm/project-nightjar/pull/52) Hold duration ceiling | `9dcd144` | Claude, same revision. No important findings. Claude had also supplied a draft of this change. |
| [#53](https://github.com/Deskinsm/project-nightjar/pull/53) HTTP request framing | `9d8db88` | ChatGPT requested changes at `6e9383d`, then reported no blocking findings at the merged head. |
| [#54](https://github.com/Deskinsm/project-nightjar/pull/54) Planner decoding failures | `29e10e2` | ChatGPT, same revision. No blocking findings. |
| [#55](https://github.com/Deskinsm/project-nightjar/pull/55) Service resource limits | `ee42728` | ChatGPT, same revision, static review after the merge, reported 2026-12-31. No blocking findings. The reviewer ran no tests. |

Claude wrote #53, #54 and #55. Its own checks of those changes are not
listed as reviews.

[`7fc1704`](https://github.com/Deskinsm/project-nightjar/commit/7fc17042d316200f7213c048d2f1254a72a8a986)
merged #55. [All six CI jobs passed](https://github.com/Deskinsm/project-nightjar/actions/runs/52036810975).
Python 3.12 reported 638 passes and two skips. All 15 Node tests passed.
The Windows job runs six test files and reported 63 passes and 92 skips. It
does not run the validation service or planner tests.

### Open review gaps

These remain open for the human sign-off. Record who closed each one and how.

- **#55 merged before its review.** The later AI review was static, with no
  independent test execution. It covers the mandatory service limits.
- **#49 has no recorded review.** It changes what an operator sees when
  validating an untrusted mission.
- **The final follow-ups to #44 and #45 have no recorded review.** The #45
  follow-up changes the migration rehearsal code.
- **The reviews of #50 to #55 are not retained on GitHub.** Attach the
  original text to the release review, or review those changes again.
- **No independent human review is recorded for any PR listed here.**

## Proposed release notes

- Explicit reviewer confirmation, encrypted signing keys, registry-backed
  v2 approvals, rotation and revocation, and single-use reservations.
- Independent stop and recovery paths in a deterministic model. A signed
  executor and immutable installation purpose separate it from dry runs.
- Shared refusal evidence, per-file hash chains and offline review tools.

Bug fixes

- `nightjar validate` prints the mission description as an escaped, quoted
  string. Untrusted text can no longer add a false verdict line or send
  control characters to the terminal (#49).
- If the final record in a mission’s audit log exceeds the 1 MiB record limit,
  the simulation host returns exit 5 instead of dropping the client connection.
  The approval stays spent. The limit applies to one record, not to the total
  size of the log (#50).
- The validation service returns a structured 400 error for JSON that exceeds
  Python’s decoder limits (#51).
- Extreme hold durations no longer crash validation or the supervised hosts.
  The mission schema refuses holds above 86,400 seconds (#52). See the
  [hold limits](safety-policy.md#hold-duration-limits).
- `parse_planner_output` reports every expected decoding failure as
  `PlannerError`. Programming errors now propagate (#54).

Validation service hardening

- Every handler reads the whole request body, or refuses it and closes the
  connection. Leftover bytes can no longer run as a second request (#53).
- Each request must arrive within 10 seconds. Partial progress and idle
  keep-alive cannot extend the deadline (#55).
- Response writes must finish within 20 seconds of the start of that same
  request deadline. This is an absolute limit, not 20 seconds per write (#55).
- The service handles at most 16 connections at once (#55).

The service remains loopback-only and cannot authorize or execute a mission.

Compatibility changes

- A hold above 86,400 seconds is now a schema error. `nightjar validate` exits
  2 instead of 1. The service returns 422 instead of 200 with
  `approved: false`.
- The service refuses chunked requests, conflicting or malformed framing and
  truncated bodies with 400. A declared body over 64 KiB gets 413 on every route.
- Timed-out connections and connections above the cap close without an HTTP
  response. Clients that stay idle for more than 10 seconds must reconnect.

Breaking changes include fresh purpose-bound provisioning, a new signed
executor name and retirement of caller-selected trust overrides and v1
launchers. Stop and archive old installations first. See the
[upgrade procedure](key-custody.md#installation-purpose). The package
version and release tag remain unchanged pending review.

## Reproduce the model evidence

Use a clean checkout on POSIX. The fixture creates disposable keys and
synthetic inputs. It never needs an operator's keys or a running PX4
instance. It signs with an ephemeral fixture key, so this exercise does
not test human passphrase entry. Keep each output directory new.
Compare HEAD with the full candidate SHA from the review record. Stop if
it differs or Git status prints changes. Record tool versions and results.

```sh
git rev-parse HEAD
git status --porcelain --untracked-files=all
python --version
node --version
python -m pip install -e ".[dev]"
python -m pip check
ruff check .
ruff format --check .
python -m pytest -q -rs
node --test clients/atak-plugin/offline-demo.test.mjs clients/observatory/inspector.test.mjs
python -m scripts.model_acceptance evidence/model-socket --transport socket
```

Socket mode runs CLI clients in separate processes against a temporary
Unix socket in an isolated directory. The fixture redirects the endpoint
in test code only. The host and model share a process. Direct mode uses
the same host API without the CLI or socket and is useful in restricted
workspaces. Always report which transport was exercised.

```sh
python -m scripts.model_acceptance evidence/model-direct --transport direct
```

| Case | Exit | New reservations | Required observation |
| --- | ---: | ---: | --- |
| Success | 0 | 1 | Completed lifecycle, two transitions |
| Replay | 4 | 0 | Identical envelope refused, no lifecycle file |
| Wrong executor | 4 | 0 | Valid dry-run signature refused |
| Lost acknowledgement | 5 | 1 | Failure recorded after confirmed model landing |
| Stop between transitions | 4 | 1 | Stop acknowledged within two seconds, model disarmed |
| Revoked key | 4 | 0 | Previously signed request refused after confirmed revocation |

The runner checks final model state, handoff counts, nonce deltas, reasons,
recovery and audit chains. It writes a manifest only after all cases and
final stop publication succeed. Treat incomplete directories as failed runs.
The bundle includes signed synthetic envelopes, public verification material,
chain heads and file digests. Never substitute real keys. Keep a trusted
manifest digest separately. A locally editable manifest cannot prove origin
or exclude wholesale replacement. One stop measurement cannot establish
worst-case latency. The manifest records the Git revision, Python version and
versions of cryptography, PyNaCl, Pydantic and pydantic-core.

Use a fresh interpreter with an editable install from this checkout. The
runner and socket clients check loaded Nightjar module paths before and
after use. The runner requires a clean Git status for `src/`, `scripts/`,
`missions/` and `pyproject.toml` at both ends of collection, including
staged changes and non-ignored untracked files. A different final HEAD
also blocks the manifest. Keep the checkout and environment isolated and
unchanged throughout. These checks assume trusted Git and Python environments
and cannot detect every transient change. Discard earlier bundles from
`490eea4` and regenerate on the exact reviewed release commit.

## Verify a bundle offline

Use a trusted POSIX installation of this revision with the core dependencies.
Run from the trusted checkout, outside the evidence directory. Supply the
full candidate commit from the review record and the SHA-256 digest of the
original `manifest.json` or `report.json` retained separately at collection.
Each run has its own digest. Use lowercase hexadecimal. Deriving the expected
digest from the copy under review would defeat the origin check.

```sh
python -B -m scripts.verify_evidence direct evidence/model-direct --commit "$CANDIDATE" --sha256 "$DIRECT_SHA256"
python -B -m scripts.verify_evidence socket evidence/model-socket --commit "$CANDIDATE" --sha256 "$SOCKET_SHA256"
python -B -m scripts.verify_evidence migration "$HOME/nightjar-rehearsal" --commit "$CANDIDATE" --sha256 "$REPORT_SHA256"
python -B -m scripts.verify_evidence report-only review-copy --commit "$CANDIDATE" --sha256 "$REPORT_SHA256"
```

| Mode | Required contents and checks |
| --- | --- |
| `direct` or `socket` | Exact six-case model layout and transport, 19 file digests, fixture identity, Ed25519 signatures, mission and policy bindings, replay equality, nonce uniqueness outside replay, seven audit chains, final heads, counts and event details. |
| `migration` | Original rehearsal directory with report and private archive. Checks archive inventory and hashes, stop and host observations, and the archived control. Recomputes the old pin from the single enrollment in the legacy database. The new pin is a reported observation. Keep this review local. |
| `report-only` | Separate directory containing only `report.json`. Checks the report against its digest and expected fields. Does **not** verify any private files or independently establish the old stop. |

Only a consistent full bundle exits 0. Rejected evidence exits 1 and
invalid arguments exit 2. **Exit 3 means a consistent report without archive
verification.** Never count it as a full pass. Require the intended mode
and exit 0 for each full check. Missing evidence leaves the gate open.

Migration verification requires a trusted temporary directory and SQLite
with `trusted_schema` support. It copies the already hashed bytes there,
opens the copy read-only and immutable, and checks the fixture schema,
empty reservation table, enrollment key and history digest. It never
opens the database path recorded in the control file. The temporary copy
is removed on normal exit. A coordinated rewrite of all artifacts still
requires a trustworthy external digest to detect.

Audit times must be non-decreasing within each file. Equal timestamps are
allowed. Clock rollback requires investigation. This check cannot establish
ordering across files or independent clock accuracy.

Use a static copy under trusted parent directories. The
reader rejects extra entries, links, special files and duplicate JSON keys.
Limits are 64 KiB per input, 4 KiB for the archived control and 4 MiB for
the database. The reader accepts directories only and never extracts ZIPs.

The verifier uses its own scenario expectations and the project's read-only
signature and audit primitives. It never runs a collector, executes a mission
or consults a live registry. The retained digest anchors the bundled public
key. Historical signature checks confer no current authority. Commit matching
checks the recorded revision against the supplied SHA. It cannot prove what
code ran. Reported timings, reservation counts and registry decisions remain
collector observations. Compare versions with the collection record and
review both transports. These checks cannot establish PX4 behavior or
replace independent human review.

## Inspect the candidate bundles

1. Capture the SHA-256 digest of each original `manifest.json` separately
   at collection time. Verify it against that trusted copy before relying
   on any embedded digest. Reject unexpected files, missing files and
   mismatched hashes. Exclude private keys, databases and operator data.
2. Check `commit`, `source_changed` (false), `transport`, `scope`, Python
   and dependency versions against the collection record. Reconcile each
   scenario with the table above. Compare outcomes across transports.
   Fresh keys, signatures and timestamps make bundle bytes differ.
3. Verify each JSONL chain with the
   [offline verifier](../README.md#verify-audit-evidence-offline).
   Compare both the final head and record count with the trusted manifest.
   A checkpoint match alone allows later appends. Check that replay uses
   the identical signed envelope and that each refusal has the expected
   ledger entry. Preserve the original artifacts for independent review.
