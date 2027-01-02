"""Independent expectations for the notification experiment."""

import unittest
from itertools import permutations

from delayed_revocation import View, schedules, simulate


class DelayedRevocationTests(unittest.TestCase):
    def test_complete_unique_schedules(self):
        work = ("submit", "commit", "observe")
        expected = set()
        for extra in ((), ("revoke",), ("revoke", "notify")):
            for order in permutations(work + extra):
                if tuple(x for x in order if x in work) != work:
                    continue
                if tuple(x for x in order if x in extra) == extra:
                    expected.add(order)
        actual = list(schedules())
        self.assertEqual(len(actual), 15)
        self.assertEqual(set(actual), expected)

    def test_every_outcome_against_event_order(self):
        for order in schedules():
            before = order[: order.index("commit")]
            for view in View:
                with self.subTest(order=order, view=view):
                    trace = simulate(view, order)
                    denied = ("revoke" if view is View.SHARED else "notify") in before
                    self.assertEqual(trace.events.count("refused"), int(denied))
                    self.assertEqual(trace.events.count("suspended"), int(not denied))
                    self.assertEqual(trace.late, "revoke" in before and not denied)
                    self.assertIn(
                        "observed active" if denied else "observed suspended", trace.events
                    )

    def test_late_notification_cannot_undo_a_suspension(self):
        order = ("submit", "revoke", "commit", "notify", "observe")
        self.assertEqual(
            simulate(View.LOCAL, order).events,
            (
                "approved",
                "queued",
                "revoked",
                "suspended",
                "provider updated",
                "observed suspended",
            ),
        )
        self.assertFalse(simulate(View.SHARED, order).late)

    def test_late_observation_is_allowed(self):
        order = ("submit", "commit", "revoke", "notify", "observe")
        for view in View:
            trace = simulate(view, order)
            self.assertFalse(trace.late)
            self.assertEqual(trace.events[-1], "observed suspended")

    def test_impossible_orders_and_unknown_views(self):
        work = ("submit", "commit", "observe")
        for extra in (("notify",), ("notify", "revoke"), ("revoke", "revoke"), ("commit",)):
            with self.assertRaises(ValueError):
                simulate(View.LOCAL, work + extra)
        with self.assertRaises(ValueError):
            simulate("unknown", work)
