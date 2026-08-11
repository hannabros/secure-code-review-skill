import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PLANNER = ROOT / "skills" / "secure-code-review" / "scripts" / "review_plan.py"


class ReviewPlanTest(unittest.TestCase):
    def test_routes_common_and_python_guides_from_git_aware_inventory(self):
        with tempfile.TemporaryDirectory() as raw_temp:
            repo = Path(raw_temp) / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            (repo / "app.py").write_text("print('ok')\n", encoding="utf-8")
            (repo / "tree.ts").write_text("export const value = 1\n", encoding="utf-8")
            (repo / "ignored.go").write_text("package main\n", encoding="utf-8")
            (repo / ".gitignore").write_text("*.go\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True)

            result = subprocess.run(
                [sys.executable, str(PLANNER), str(repo)],
                check=True,
                capture_output=True,
                text=True,
            )
            plan = json.loads(result.stdout)

            languages = {item["id"] for item in plan["languages"]}
            self.assertIn("python", languages)
            self.assertIn("typescript", languages)
            self.assertNotIn("go", languages)
            routes = {item["id"]: item for item in plan["guide_routes"]}
            self.assertTrue(routes["software-security-guide-2021"]["enabled"])
            self.assertTrue(routes["python-secure-coding-guide-2022"]["enabled"])
            self.assertEqual(
                routes["python-secure-coding-guide-2022"]["matched_languages"],
                ["python"],
            )
            self.assertEqual(plan["coverage_summary"]["software_guide_controls"], 49)
            self.assertEqual(plan["coverage_summary"]["python_guide_controls"], 45)
            self.assertEqual(plan["coverage_summary"]["merged_controls"], 49)
            self.assertEqual(len(plan["coverage"]), 49)
            sql = next(item for item in plan["coverage"] if item["control_id"] == "sql-injection")
            self.assertEqual(sql["status"], "pending")
            self.assertEqual(
                {basis["guide_id"] for basis in sql["bases"]},
                {"software-security-guide-2021", "python-secure-coding-guide-2022"},
            )
            null_control = next(
                item for item in plan["language_conditioned_controls"]
                if item["id"] == "null-pointer-dereference"
            )
            self.assertTrue(null_control["enabled"])
            self.assertEqual(null_control["matched_languages"], ["python", "typescript"])

    def test_null_pointer_control_applies_to_python(self):
        with tempfile.TemporaryDirectory() as raw_temp:
            root = Path(raw_temp)
            (root / "app.py").write_text("value = 1\n", encoding="utf-8")

            result = subprocess.run(
                [sys.executable, str(PLANNER), str(root)],
                check=True,
                capture_output=True,
                text=True,
            )
            plan = json.loads(result.stdout)

            row = next(
                item for item in plan["coverage"]
                if item["control_id"] == "null-pointer-dereference"
            )
            self.assertEqual(row["status"], "pending")
            self.assertIn("python", row["matched_languages"])
            software_basis = next(
                basis for basis in row["bases"]
                if basis["guide_id"] == "software-security-guide-2021"
            )
            self.assertIn("python", software_basis["matched_languages"])

    def test_does_not_enable_python_guide_without_python(self):
        with tempfile.TemporaryDirectory() as raw_temp:
            root = Path(raw_temp)
            (root / "service.ts").write_text("export const value = 1\n", encoding="utf-8")

            result = subprocess.run(
                [sys.executable, str(PLANNER), str(root)],
                check=True,
                capture_output=True,
                text=True,
            )
            plan = json.loads(result.stdout)
            routes = {item["id"]: item for item in plan["guide_routes"]}

            self.assertTrue(routes["software-security-guide-2021"]["enabled"])
            self.assertFalse(routes["python-secure-coding-guide-2022"]["enabled"])
            self.assertEqual(plan["coverage_summary"]["software_guide_controls"], 49)
            self.assertEqual(plan["coverage_summary"]["python_guide_controls"], 0)
            self.assertEqual(len(plan["coverage"]), 49)


if __name__ == "__main__":
    unittest.main()
