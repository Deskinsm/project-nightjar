# Nightjar 2.0 research · Withdrawing an account suspension

A fictional analyst proposes suspending one synthetic account. A reviewer approves,
then withdraws permission. Can the account still change after withdrawal takes effect?

This is an offline model of event order. It uses no accounts, credentials, network,
wall clock or Nightjar runtime. Approval is an initial condition. There is no
signing or human verification here. This study changes no 1.5 release criteria.

## Reproduce

From the repository root with Python 3.10 or later, run both commands. The
research tests are separate from the default release test paths.

```sh
python research/identity/revocation.py
python -m unittest discover -s research/identity -v
```

## What counts as a violation?

Withdrawal becomes effective at the **revoked** event. The **suspended** event
is the first change of account state and represents binding acceptance in this
model. If suspended follows revoked, mark the trace LATE. A later observation
of an earlier suspension is allowed. Withdrawal does not reverse a completed
operation. OK means this ordering rule held, including when the request was refused.

The four steps are submit, optional separate check, commit, observe. Enumerate
all five places to insert one withdrawal plus a control with no withdrawal.
A skipped check keeps its place so we can compare the same schedules.

| Withdrawal timing | Check at submission | Separate recheck | Atomic check and commit |
| --- | --- | --- | --- |
| None | Suspended | Suspended | Suspended |
| Before submission | Active | Active | Active |
| After submission, before check | Late | Active | Active |
| After check, before commit | Late | Late | Active |
| After commit, before observation | Suspended | Suspended | Suspended |
| After observation | Suspended | Suspended | Suspended |

The critical trace is **queued → checked → revoked → suspended**.
A separate recheck leaves a gap. For rules that skip that check the two
middle withdrawal positions are equivalent. Counts are not probabilities.

The atomic rule assumes one authority orders withdrawal and the account
update together. Its result follows from that assumption. A real provider
may bind a request at queue admission, long before the account changes.
No conclusion here establishes that an external provider offers atomicity.
The model excludes concurrent proposals, retries, crashes, stale replicas,
new approvals and recovery. No experiment contacted an identity provider.

## Review brief for Grok or another reviewer

Record the exact commit, Python version, commands, outputs and any skipped work.
Keep the review read-only and synthetic.

1. Independently derive the table. Which traces would change if queue admission
   were binding? Distinguish revoking authority from undoing an earlier action.
2. Check whether the tests would catch a rule that always refuses, a stale
   recheck, or mistaking observation time for commit time.
3. Identify assumptions that make the atomic result hold by construction.
   Propose a minimal follow-up with delayed notification of withdrawal.

Return findings with file references and label the review as AI-assisted.
Human release approval remains separate.

## Experiment 2 · What if the provider learns about withdrawal late?

Run these from the repository root. The discovery command runs both studies.

```sh
python research/identity/delayed_revocation.py
python -m unittest discover -s research/identity -v
```

An already approved request arrives at a queue. The authority can withdraw
permission before or after arrival. Queueing alone has no effect on the account.
Both providers check permission and change the account in one indivisible step.
The only difference is which state they read.

- **Shared authority** sees withdrawal as soon as it occurs.
- **Provider copy** starts with the same approval and learns of withdrawal
  only when notified. Delivery after suspension does not undo it.

A late suspension means the authority withdrew permission before the account
changed. A notification or observation after the change is a separate event.
The key counterexample is **queued → revoked → suspended → provider updated**.
The local check was current with respect to the provider's copy and stale
with respect to the authority.

We preserve submit → commit → observe and, when present, revoke → notify.
There is one control, four positions for withdrawal without notification
and ten ways to insert both events. Adjacent revoke and notify mean no
modeled work occurs between them. There is no elapsed-time model.

| Notification category | Orders per view | Late with shared authority | Late with provider copy |
| --- | ---: | ---: | ---: |
| No withdrawal | 1 | 0 | 0 |
| Immediate (adjacent events) | 4 | 0 | 0 |
| At least one work step between withdrawal and notice | 6 | 0 | 4 |
| No notice during the trace | 4 | 0 | 2 |
| Total | 15 | 0 | 6 |

These counts describe orders, not failure probabilities. The four delayed
violations all place commit between withdrawal and notification. Three of
the six total violations have withdrawal before queue arrival, three after.
An absent notice may be delayed beyond observation or lost. This experiment
cannot distinguish them. Equal-time events, retries, new grants, clocks and
real provider behavior remain outside this model. This is a separate schedule
space from experiment 1, so raw counts across studies are not comparable.

### Questions for independent review

1. Derive the late cases from event order alone. Does the implementation
   quietly treat notification as the effective withdrawal?
2. Which conclusions survive if queue admission is binding? Identify late
   effects separately from late authorization decisions.
3. What changes if submission itself requires a fresh authority check?
   Identify a counterexample that still survives that extra check.
