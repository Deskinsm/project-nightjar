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
