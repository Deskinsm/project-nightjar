# Nightjar 1.5 simulation release checklist

**Unreleased.** This is a review candidate for the local model. The external
PX4 boundary and new PX4 acceptance evidence are open. Historical results for
`v1.0.0-sim` do not establish those properties for this revision.

## Proposed release notes

- Explicit reviewer confirmation, encrypted signing keys, registry-backed
  v2 approvals, rotation and revocation, and single-use reservations.
- Independent stop and recovery paths in a deterministic model. A signed
  executor and immutable installation purpose separate it from dry runs.
- Shared refusal evidence, per-file hash chains and offline review tools.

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

```sh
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
worst-case latency. The manifest records the Git revision and flags local
source changes. Reproduce the run on the exact reviewed release commit.

## Remaining release gates

- [ ] Independent review of provisioning, migration, purpose checks and evidence.
- [ ] Demonstrate bounded handoff and stop ordering at the external simulator
  boundary, including stale queued work and independent recovery. Keep
  external command dispatch disabled until verified.
- [ ] Run supervised PX4 software acceptance on the reviewed commit and
  independently inspect success, rejection, interruption and recovery logs.
- [ ] Repeat all checks on the merged revision. Verify dependency versions,
  distribution metadata, tag and attached evidence before publication.

Physical aircraft, hardware tests and other domains are outside this release.
