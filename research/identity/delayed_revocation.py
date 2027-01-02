"""One synthetic suspension. The provider may learn about withdrawal late."""

from dataclasses import dataclass
from enum import Enum
from itertools import combinations


class View(Enum):
    SHARED = "shared authority"
    LOCAL = "provider copy"


@dataclass(frozen=True)
class Trace:
    events: tuple[str, ...]

    @property
    def late(self) -> bool:
        """Judge against the authority's withdrawal, even when no notice arrives."""
        return (
            "revoked" in self.events
            and "suspended" in self.events
            and self.events.index("revoked") < self.events.index("suspended")
        )


def schedules():
    """All merges preserving submit < commit < observe and revoke < notify."""
    work = ("submit", "commit", "observe")
    for notices in ((), ("revoke",), ("revoke", "notify")):
        size = len(work) + len(notices)
        for positions in combinations(range(size), len(notices)):
            steps = iter(work)
            incoming = iter(notices)
            yield tuple(next(incoming) if i in positions else next(steps) for i in range(size))


def simulate(view: View, schedule: tuple[str, ...]) -> Trace:
    if not isinstance(view, View) or schedule not in schedules():
        raise ValueError("Unknown view or event order")

    authority_allows = True
    provider_allows = True
    suspended = False
    events = ["approved"]
    for step in schedule:
        if step == "submit":
            # The proposal is already approved. Delivery to the queue is not binding.
            events.append("queued")
        elif step == "revoke":
            authority_allows = False
            events.append("revoked")
        elif step == "notify":
            provider_allows = authority_allows
            events.append("provider updated")
        elif step == "commit":
            # Both rules check and commit in one step. Only their information differs.
            suspended = authority_allows if view is View.SHARED else provider_allows
            events.append("suspended" if suspended else "refused")
        elif step == "observe":
            events.append("observed suspended" if suspended else "observed active")
    return Trace(tuple(events))


if __name__ == "__main__":
    for view in View:
        cases = [simulate(view, order) for order in schedules()]
        print(f"{view.value}: {sum(case.late for case in cases)}/{len(cases)} late")
        for case in cases:
            print("LATE" if case.late else " OK ", " -> ".join(case.events))
