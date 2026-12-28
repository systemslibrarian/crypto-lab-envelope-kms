"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest
from collections import Counter

from kit_checks import ROOT, FrameChecks, oracle, run_game

CASES = json.loads((ROOT / "fixtures" / "scenarios.json").read_text(encoding="utf-8"))["cases"]


class EnvelopeKmsTests(FrameChecks, unittest.TestCase):
    EXERCISE = "whose-dek"
    SOLUTION = STARTER = "whose_dek.py"
    # This program believes that the policy of a KEK also stops an attacker who holds the key itself.
    CONTROL = ("answers.append(by_key or by_kms)", "answers.append(by_kms)")
    WRONG_ITEMS = (1, 0, "True", None, [True])

    def test_scenarios_worked_out_by_hand_are_reproduced(self):
        for one in CASES:
            with self.subTest(one["why"]):
                self.assertEqual([outcome.answer for outcome in oracle.run_attack(one["info"])], one["exposed"])
                self.assertEqual([reading[0] for reading in oracle.read_scenario(one["info"])], one["exposed"])
                game = oracle.create_game(self.EXERCISE, one["info"])
                self.assertEqual(self.program()(run_game.open_oracle(game)[0]), one["exposed"])

    def test_four_more_careless_programs_never_win(self):
        for change in (('kek["policy"] == "log_only" or caller in kek["grants"]', 'caller in kek["grants"]'),
                       (' or caller in kek["grants"]', ""),
                       (' and record["version"] == stolen["version"]', ""),
                       ("by_key or by_kms)", 'by_key or by_kms and record["version"] == kek["active_version"])')):
            careless = self.program(*change)
            self.assertFalse(any(run_game.play(careless, self.EXERCISE).won for _ in range(20)))

    def test_every_scenario_makes_sense_and_all_answers_are_equally_likely(self):
        answers = Counter()
        for _ in range(600):
            info = oracle.draw_scenario()
            keks = {one["kek"]: one for one in info["keks"]}
            self.assertEqual([record["tenant"] for record in info["records"]], oracle.TENANTS)
            self.assertEqual(list(keks), oracle.KEKS)
            self.assertIn(info["caller"], oracle.CALLERS)
            for one in [*info["records"], info["stolen_key"]]:
                self.assertIn(one["version"], range(1, keks[one["kek"]]["active_version"] + 1))
            for one in keks.values():
                self.assertIn(one["policy"], ("log_only", "grant_check"))
                self.assertTrue(1 <= len(one["grants"]) <= 2 and set(one["grants"]) <= set(oracle.CALLERS))
            readings = oracle.read_scenario(info)
            for careless in range(1, 6):
                self.assertTrue(any(one[0] != one[careless] for one in readings))
            answers[tuple(one[0] for one in readings)] += 1
        # C(8,3) + C(8,4) + C(8,5) = 182 lists, 3.3 games each on average, and 56 of them have three True.
        # So 185 of 600 games on average have three True, and 11 is one deviation.
        self.assertGreater(len(answers), 150)
        self.assertLess(max(answers.values()), 18)
        self.assertTrue(125 < sum(count for one, count in answers.items() if sum(one) == 3) < 245)

    def test_only_the_right_key_and_the_right_context_open_something(self):
        key, other, text = bytes(32), bytes(31) + b"\x01", b"text that is longer than one block of thirty-two bytes"
        locked = oracle.lock(key, text, b"tenant=A")
        self.assertEqual(oracle.unlock(key, locked, b"tenant=A"), text)
        self.assertIsNone(oracle.unlock(other, locked, b"tenant=A"))
        self.assertIsNone(oracle.unlock(key, locked, b"tenant=B"))


if __name__ == "__main__":
    unittest.main()
