import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "secure-code-review" / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))

import rule_packs  # noqa: E402
from analyzer.walk import analyze_source  # noqa: E402
from report_accuracy import evaluate  # noqa: E402

FIXTURES = ROOT / "tests" / "rules" / "null-pointer-dereference"


class NullRuleFixtureTest(unittest.TestCase):
    def test_fixture_verdicts_match_expected_exactly(self):
        report = evaluate(FIXTURES)
        problems = {
            name: {"fp": row["false_positives"], "fn": row["false_negatives"]}
            for name, row in report["fixtures"].items()
            if row["false_positives"] or row["false_negatives"]
        }
        self.assertEqual(problems, {})

    def test_renamed_variant_matches_guide_bad_shape(self):
        """Verdicts must not depend on identifier names."""
        report = evaluate(FIXTURES)
        shape = lambda name: sorted(
            (item["sink_line"] - item["source_line"], item["kind"])
            for item in report["fixtures"][name]["actual"]
        )
        self.assertEqual(shape("guide_bad.py"), shape("renamed_variables.py"))

    def test_safe_variants_report_nothing(self):
        report = evaluate(FIXTURES)
        for name in ("guide_good.py", "short_circuit_safe.py", "split_function.py"):
            self.assertEqual(report["fixtures"][name]["actual"], [], name)

    def test_every_pack_example_pair_behaves(self):
        packs = rule_packs.load_packs()
        for rule_id, pack in packs.items():
            if "python" not in pack["applies_to"]["languages"]:
                continue
            vulnerable = analyze_source(pack["examples"]["vulnerable"], "example.py", packs)
            safe = analyze_source(pack["examples"]["safe"], "example.py", packs)
            self.assertTrue(
                any(item.rule_id == rule_id for item in vulnerable.evidence),
                f"{rule_id}: vulnerable example not detected",
            )
            self.assertEqual(
                [item for item in safe.evidence if item.rule_id == rule_id],
                [],
                f"{rule_id}: safe example produced findings",
            )


if __name__ == "__main__":
    unittest.main()
