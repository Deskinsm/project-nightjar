"""Offline thought experiment. One synthetic account, one approved suspension."""

from dataclasses import dataclass
from enum import Enum


class Rule(Enum):
    SUBMIT = "submission only"
    RECHECK = "separate recheck"
    ATOMIC = "atomic check and commit"


STEPS = ("submit", "check", "commit", "observe")


@dataclass(frozen=True)
class Result:
    events: tuple[str, ...]
    suspended: bool

    @property
    def late(self) -> bool:
        return (
            "revoked" in self.events
            and "suspended" in self.events
            and self.events.index("revoked") < self.events.index("suspended")
        )


def schedules():
    """Insert a single withdrawal at each boundary, plus a no-withdrawal control."""
    yield STEPS
    for i in range(len(STEPS) + 1):
        yield STEPS[:i] + ("revoke",) + STEPS[i:]


def simulate(rule: Rule, schedule: tuple[str, ...]) -> Result:
    if not isinstance(rule, Rule) or schedule not in schedules():
        raise ValueError("Unknown rule or event order")

    authorized = True
    pending = False
    suspended = False
    events = ["approved"]
    for step in schedule:
        if step == "revoke":
            authorized = False
            events.append("revoked")
        elif step == "submit":
            pending = authorized
            events.append("queued" if pending else "refused")
        elif step == "check":
            if pending and rule is Rule.RECHECK:
                pending = authorized
                events.append("checked" if pending else "refused")
            else:
                events.append("no separate check")
        elif step == "commit":
            # ATOMIC assumes withdrawal and this entire step share one ordered state.
            # No event can occur between reading authority and changing the account.
            if pending:
                if rule is Rule.ATOMIC and not authorized:
                    events.append("refused")
                else:
                    suspended = True
                    events.append("suspended")
                pending = False
            else:
                events.append("no pending request")
        elif step == "observe":
            events.append("observed suspended" if suspended else "observed active")
    return Result(tuple(events), suspended)


if __name__ == "__main__":
    for rule in Rule:
        print(rule.value)
        for order in schedules():
            result = simulate(rule, order)
            print("  ", "LATE" if result.late else "OK  ", " -> ".join(result.events))
