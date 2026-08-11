import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "secure-code-review" / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))

from report_accuracy import evaluate  # noqa: E402

RULES_ROOT = ROOT / "tests" / "rules"
DIRECTORIES = (
    "improper-exception-handling",
    "missing-error-response",
    "debug-code-left-in-production",
)


class NewRuleFixtureTest(unittest.TestCase):
    def test_fixture_verdicts_match_expected_exactly(self):
        for name in DIRECTORIES:
            with self.subTest(rules=name):
                report = evaluate(RULES_ROOT / name)
                problems = {
                    fixture: {"fp": row["false_positives"], "fn": row["false_negatives"]}
                    for fixture, row in report["fixtures"].items()
                    if row["false_positives"] or row["false_negatives"]
                }
                self.assertEqual(problems, {})

    def test_fail_closed_fixtures_report_nothing(self):
        report = evaluate(RULES_ROOT / "improper-exception-handling")
        for name in ("guide_good.py", "narrow_and_logged.py", "ambiguous_guarded.py"):
            self.assertEqual(report["fixtures"][name]["actual"], [], name)

    def test_unamplified_swallow_is_advisory_not_confirmed(self):
        report = evaluate(RULES_ROOT / "missing-error-response")
        hints = {
            row["verdict_hint"]
            for fixture in report["fixtures"].values()
            for row in fixture["actual"]
        }
        self.assertEqual(hints, {"advisory"})

    def test_plain_debug_output_is_not_reported(self):
        report = evaluate(RULES_ROOT / "debug-code-left-in-production")
        self.assertEqual(report["fixtures"]["plain_debug.py"]["actual"], [])


if __name__ == "__main__":
    unittest.main()
