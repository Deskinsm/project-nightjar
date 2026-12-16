# External simulator acceptance criteria for 1.5

**Open. External dispatch stays disabled.** This document defines the
evidence needed to review a future isolated PX4 software simulator. The
[historical harness](px4-acceptance.md) is retired. The current
[model bundle](release-1.5.md) covers only in-process state changes.

## What can be checked today

Start with the [Linux lab readiness check](simulation-readiness.md). It cannot establish external acceptance.

Run `python -m pytest -q tests/test_cli_mavsdk.py` on a POSIX checkout
with Unix sockets. These tests use disposable registries and synthetic
missions. No simulator service is required.

| Interruption point | Required result | Test in [test_cli_mavsdk.py](../tests/test_cli_mavsdk.py) |
| --- | --- | --- |
| Complete request queued on the old listener across stop and re-enable | Refusal without reservation or lifecycle log. Fresh submission succeeds once. | `test_queued_socket_request_cannot_cross_session` |
| Before either reservation check or on delivery of a stale confirmation across stop and re-enable | No further transition. Cleanup returns the model to ground. The reservation stays spent and replay fails. | `test_delayed_handoff_cannot_cross_session` |
| After confirmation with the registry lock still held at either transition | Local stop closes before the worker resumes. The worker is refused and the model ends on the ground. | `test_stop_with_registry_check_blocked` |
| Acknowledgement lost after the second transition with registry unavailable | Recovery completes independently and the original run fails. | `test_recovery_independent_of_registry_and_new_session` |
| Acknowledgement lost and recovery also times out | Failure log preserves both errors. No completion or confirmed landing claim. | `test_lost_ack_and_failed_recovery_cannot_claim_completion` |

The `stale-confirmation` case deliberately releases the registry lock early
and passes the previously confirmed binding to the gate after re-enable.
In normal operation the lock spans the decision. Local stop can close
admission during this interval, but durable publication waits for the lock.

The listener queue is upstream of authorization. The paused worker has
already spent an approval. Neither test observes a downstream transport
queue. The two-second stop assertion is a regression threshold for local
admission closure only. It excludes durable publication and simulator delay.

## What an external run must demonstrate

Before collecting results, document the isolated software-only environment,
distinct signed executor and installation purpose, and the exact point
where the simulator irreversibly accepts a transition. Reject legacy,
dry-run and in-process approvals before reservation. If downstream work can
still wait or retry, a client call returning is insufficient evidence of
acceptance.

Predeclare numeric limits and clock uncertainty for handoff, stop closure,
durable publication, recovery and the observation interval after restart.
Justify the interval against all queue and retry lifetimes. Use a common
monotonic timeline or correlated clocks with measured error bounds. If the
order is ambiguous, a limit is absent or a queue lifetime is unknown, leave
the gate open.

| Case | Required independent observation |
| --- | --- |
| Success and replay | One reservation, one expected sequence and confirmed final state. Resubmission produces a refusal and no further effect. |
| Stop while work waits downstream, before each controlled transition | Hold and release delivery across stop, re-enable and restart in separate trials. No stale acceptance or duplicate effect, including delayed retries. |
| Stop racing acceptance | Record both orderings. Work accepted before closure may finish. No old-session acceptance after closure. Distinguish receipt time from effect time. |
| Missing acknowledgement, client disconnect or host interruption | No automatic resubmission or refund. Reconcile the last accepted effect with simulator observations, including after restart. |
| Registry unavailable during recovery | Cleanup proceeds independently. Record the observed final state. Missing confirmation or failed cleanup blocks a success claim. |

For each case retain the reviewed revision, dependency and simulator versions,
isolation settings, trial count, declared limits, session and request
correlation identifiers, reservation deltas, stop request, closure and
publication times, exit status, lifecycle and refusal records, and an
independent simulator trace. Preserve failed trials. Keep manifest digests
and audit checkpoints separately. Never include private keys or registry
databases.

An independent reviewer must reconcile each trace with the host records
and check the bounds, including the worst observed trial. Missing evidence
leaves the gate open. A finite test run alone cannot establish a worst-case
bound. Review the transport's ordering and timeout guarantees as well.
