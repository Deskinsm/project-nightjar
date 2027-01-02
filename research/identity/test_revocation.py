"""Run with python -m unittest discover -s research/identity -v."""

import unittest

from revocation import STEPS, Rule, schedules, simulate


class RevocationTests(unittest.TestCase):
    def test_all_positions_and_control(self):
        cases = list(schedules())
        self.assertEqual(len(set(cases)), 6)
        self.assertEqual(cases[0], STEPS)
        self.assertEqual([s.index("revoke") for s in cases[1:]], list(range(5)))

    def test_outcomes_and_order(self):
        # Columns: no withdrawal, before submit, before check, before commit,
        # before observation, after observation. A = active, S = suspended.
        expected = {
            Rule.SUBMIT: ("SASSSS", {2, 3}),
            Rule.RECHECK: ("SAASSS", {3}),
            Rule.ATOMIC: ("SAAASS", set()),
        }
        for rule in Rule:
            states, late = expected[rule]
            for i, order in enumerate(schedules()):
                with self.subTest(rule=rule, order=order):
                    result = simulate(rule, order)
                    self.assertEqual(result.suspended, states[i] == "S")
                    self.assertEqual(result.late, i in late)
                    self.assertEqual(result.events.count("suspended"), int(result.suspended))

    def test_observation_after_withdrawal_is_not_late_acceptance(self):
        order = ("submit", "check", "commit", "revoke", "observe")
        for rule in Rule:
            result = simulate(rule, order)
            self.assertEqual(result.events[-3:], ("suspended", "revoked", "observed suspended"))
            self.assertFalse(result.late)

    def test_unknown_rule_and_malformed_order(self):
        with self.assertRaises(ValueError):
            simulate("unknown", STEPS)
        with self.assertRaises(ValueError):
            simulate(Rule.ATOMIC, ("commit",) + STEPS)
