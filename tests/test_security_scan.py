import subprocess
import sys
import tempfile
import unittest
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCANNER = ROOT / "skills" / "secure-code-review" / "scripts" / "security_scan.py"
FIXTURES = ROOT / "tests" / "fixtures"


class SecurityScanTest(unittest.TestCase):
    def scan_path(self, path):
        return subprocess.run(
            [sys.executable, str(SCANNER), str(path)],
            check=False,
            capture_output=True,
            text=True,
        )

    def scan(self, fixture):
        return self.scan_path(FIXTURES / fixture)

    def test_flags_supported_dangerous_apis(self):
        result = self.scan("intentionally_vulnerable.py")

        self.assertEqual(result.returncode, 1)
        self.assertIn("subprocess call with shell=True", result.stdout)
        self.assertIn("dynamic code execution", result.stdout)
        self.assertIn("unsafe deserialization", result.stdout)
        self.assertIn("[sql-injection]", result.stdout)
        self.assertIn("[path-traversal-resource-injection]", result.stdout)
        self.assertIn("[hardcoded-sensitive-information]", result.stdout)
        self.assertIn("[null-pointer-dereference]", result.stdout)
        self.assertIn("[improper-exception-handling]", result.stdout)
        self.assertIn("[missing-error-response]", result.stdout)

    def test_does_not_flag_safe_counterparts(self):
        result = self.scan("intentionally_safe.py")

        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "Candidates: 0")

    def test_json_output_has_stable_candidate_ledger(self):
        result = subprocess.run(
            [
                sys.executable,
                str(SCANNER),
                str(FIXTURES / "intentionally_vulnerable.py"),
                "--format",
                "json",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        payload = json.loads(result.stdout)

        self.assertEqual(result.returncode, 1)
        self.assertTrue(payload["candidates"])
        self.assertEqual(
            len({item["id"] for item in payload["candidates"]}),
            len(payload["candidates"]),
        )

    def test_git_scan_excludes_ignored_untracked_files_but_keeps_tracked_files(self):
        with tempfile.TemporaryDirectory() as raw_temp:
            repo = Path(raw_temp) / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            tracked = repo / "tracked.py"
            tracked.write_text("eval(user_input)\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "tracked.py"], check=True)
            ignored = repo / "ignored.py"
            ignored.write_text("exec(user_input)\n", encoding="utf-8")
            visible = repo / "visible.pyw"
            visible.write_text("compile(user_input, '<input>', 'exec')\n", encoding="utf-8")
            (repo / ".gitignore").write_text("*.py\n", encoding="utf-8")

            result = self.scan_path(repo)

            self.assertEqual(result.returncode, 1)
            self.assertIn(str(tracked), result.stdout)
            self.assertIn(str(visible), result.stdout)
            self.assertNotIn(str(ignored), result.stdout)
            self.assertIn("Candidates: 2", result.stdout)


if __name__ == "__main__":
    unittest.main()
