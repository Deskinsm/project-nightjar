# Next session

Follow the [1.5 simulation release checklist](release-1.5.md). Start with
the [open review gaps](release-1.5.md#open-review-gaps) and independent human
sign-off.

External simulator ordering and fresh PX4 evidence remain open and required.
[Decision 0001](decisions/0001-block-external-px4-transport.md) blocks the current
external PX4 proposal, because unmodified PX4 cannot meet the strict stop rule.
Preserve the model-only boundary. Two choices need the project owner and
independent human review:

- Whether to study a redesign on paper or stop external PX4 work
- How release 1.5 proceeds while its external simulator items cannot be closed.
  A [model-only scope](release-1.5-model-only-proposal.md) is proposed, not adopted.
