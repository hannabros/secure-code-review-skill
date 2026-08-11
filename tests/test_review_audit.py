import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "secure-code-review" / "scripts"
sys.path.insert(0, str(SCRIPTS))
SPEC = importlib.util.spec_from_file_location("review_audit", SCRIPTS / "review_audit.py")
review_audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(review_audit)


class ReviewAuditTest(unittest.TestCase):
    def build_fixture_manifest(self):
        return review_audit.build_manifest([ROOT / "tests" / "fixtures"])

    def test_manifest_embeds_rule_pack_checksums(self):
        manifest = self.build_fixture_manifest()

        self.assertIn("rule_packs", manifest)
        self.assertRegex(manifest["rule_packs"]["pack_set_sha256"], r"^[0-9a-f]{64}$")
        self.assertIn("null-pointer-dereference", manifest["rule_packs"]["packs"])

    def test_analyzer_covered_probes_become_statistics(self):
        manifest = self.build_fixture_manifest()

        null_candidates = [
            item for item in manifest["candidates"]
            if item["control_id"] == "null-pointer-dereference"
        ]
        self.assertTrue(null_candidates)
        self.assertTrue(all(item["kind"] == "python-analyzer" for item in null_candidates))
        self.assertTrue(all("evidence" in item for item in null_candidates))
        stats_controls = {item["control_id"] for item in manifest["probe_statistics"]}
        self.assertIn("null-pointer-dereference", stats_controls)

    def test_unpacked_python_probes_are_function_scoped_candidates(self):
        manifest = self.build_fixture_manifest()

        unexplained = [
            item for item in manifest["candidates"] if item["kind"] == "unexplained-probe"
        ]
        self.assertTrue(unexplained)
        for item in unexplained:
            self.assertIn("symbol", item)
            self.assertLessEqual(item["end_line"] - item["start_line"], 80)

    def test_builds_single_pass_inventory_and_all_control_checks(self):
        fixture = ROOT / "tests" / "fixtures" / "intentionally_vulnerable.py"
        manifest = review_audit.build_manifest([fixture])

        self.assertEqual(len(manifest["controls"]), 49)
        self.assertEqual(manifest["stats"]["files"], 1)
        self.assertEqual(manifest["files"][0]["scan_status"], "indexed")
        self.assertEqual(len(manifest["manifest_sha256"]), 64)
        self.assertTrue(manifest["candidates"])
        self.assertEqual(
            len({item["id"] for item in manifest["candidates"]}),
            len(manifest["candidates"]),
        )
        hardcoded = [
            item for item in manifest["candidates"]
            if item["control_id"] == "hardcoded-sensitive-information"
        ]
        self.assertTrue(hardcoded)

    def test_template_seals_each_control_to_inventory_and_candidates(self):
        fixture = ROOT / "tests" / "fixtures" / "intentionally_safe.py"
        manifest = review_audit.build_manifest([fixture])
        plan = review_audit.build_plan([fixture])
        template = review_audit.build_template(manifest, plan)
        controls = {item["control_id"]: item for item in manifest["controls"]}

        self.assertEqual(len(template["coverage"]), 49)
        for coverage in template["coverage"]:
            control = controls[coverage["control_id"]]
            self.assertEqual(
                coverage["reviewed_scope_sha256"],
                control["applicable_files_sha256"],
            )
            self.assertEqual(coverage["candidate_ids"], control["candidate_ids"])

    def test_manifest_changes_when_scoped_source_changes(self):
        with tempfile.TemporaryDirectory() as raw_temp:
            source = Path(raw_temp) / "app.py"
            source.write_text("print('one')\n", encoding="utf-8")
            first = review_audit.build_manifest([source])
            source.write_text("print('two')\n", encoding="utf-8")
            second = review_audit.build_manifest([source])

            self.assertNotEqual(first["inventory_sha256"], second["inventory_sha256"])
            self.assertNotEqual(first["manifest_sha256"], second["manifest_sha256"])


CONTROL_ID = "improper-exception-handling"


class ValidateAnalysisTest(unittest.TestCase):
    def build_case(
        self,
        *,
        candidate_status,
        candidate_extra,
        coverage_status="not_found",
        advisory_count=None,
        check_status="passed",
    ):
        scope_hash = "a" * 64
        manifest = {
            "manifest_sha256": "b" * 64,
            "inventory_sha256": "c" * 64,
            "controls": [
                {
                    "control_id": CONTROL_ID,
                    "applicable": True,
                    "applicable_files_sha256": scope_hash,
                    "candidate_ids": ["EV-1"],
                    "manual_check_id": f"CHECK-{CONTROL_ID}",
                }
            ],
            "candidates": [{"id": "EV-1", "control_id": CONTROL_ID}],
            "scope_gaps": [],
            "stats": {"candidates": 1},
        }
        disposition = {
            "candidate_id": "EV-1",
            "status": candidate_status,
            "evidence": "핸들러가 예외를 삼키고 대체값을 반환한다 (근거 20자 이상).",
            "finding_ids": [],
        }
        disposition.update(candidate_extra)
        if advisory_count is None:
            advisory_count = 1 if candidate_status == "advisory" else 0
        coverage = [
            {
                "control_id": CONTROL_ID,
                "status": coverage_status,
                "reviewed_scope_sha256": scope_hash,
                "candidate_ids": ["EV-1"],
                "manual_check_ids": [f"CHECK-{CONTROL_ID}"],
                "advisory_count": advisory_count,
            }
        ]
        supplied = {
            "analysis": {
                "manifest_sha256": manifest["manifest_sha256"],
                "inventory_sha256": manifest["inventory_sha256"],
                "candidate_dispositions": [disposition],
                "manual_check_dispositions": [
                    {
                        "check_id": f"CHECK-{CONTROL_ID}",
                        "status": check_status,
                        "severity": "low",
                        "reviewed_scope_sha256": scope_hash,
                        "evidence": "전 범위 except 핸들러를 종료 형태 기준으로 검토했다.",
                        "traces": ["rg 'except' 로 전 파일 핸들러 열거"],
                        "finding_ids": [],
                    }
                ],
                "scope_gap_dispositions": [],
            }
        }
        return supplied, manifest, coverage, []

    ADVISORY = {
        "severity": "low",
        "advisory_action": "광범위 except 를 구체 예외로 한정",
        "guide_basis": ["에러처리 3"],
    }

    def test_advisory_disposition_is_accepted(self):
        case = self.build_case(candidate_status="advisory", candidate_extra=self.ADVISORY)
        audit = review_audit.validate_analysis(*case)
        self.assertEqual(audit["candidate_dispositions"][0]["status"], "advisory")

    def test_advisory_without_action_is_rejected(self):
        case = self.build_case(
            candidate_status="advisory",
            candidate_extra={"severity": "low", "guide_basis": ["에러처리 3"]},
        )
        with self.assertRaisesRegex(ValueError, "advisory_action"):
            review_audit.validate_analysis(*case)

    def test_advisory_without_guide_basis_is_rejected(self):
        case = self.build_case(
            candidate_status="advisory",
            candidate_extra={
                "severity": "low",
                "advisory_action": "광범위 except 를 구체 예외로 한정",
            },
        )
        with self.assertRaisesRegex(ValueError, "guide_basis"):
            review_audit.validate_analysis(*case)

    def test_advisory_with_finding_ids_is_rejected(self):
        case = self.build_case(
            candidate_status="advisory",
            candidate_extra={**self.ADVISORY, "finding_ids": ["SCR-001"]},
        )
        with self.assertRaisesRegex(ValueError, "invalid finding_ids"):
            review_audit.validate_analysis(*case)

    def test_missing_severity_is_rejected(self):
        case = self.build_case(candidate_status="false_positive", candidate_extra={})
        with self.assertRaisesRegex(ValueError, "severity"):
            review_audit.validate_analysis(*case)

    def test_advisory_only_control_stays_not_found(self):
        case = self.build_case(
            candidate_status="advisory",
            candidate_extra=self.ADVISORY,
            coverage_status="not_found",
            advisory_count=1,
        )
        audit = review_audit.validate_analysis(*case)
        self.assertEqual(len(audit["candidate_dispositions"]), 1)

    def test_advisory_only_control_may_not_claim_found(self):
        case = self.build_case(
            candidate_status="advisory",
            candidate_extra=self.ADVISORY,
            coverage_status="found",
            advisory_count=1,
        )
        with self.assertRaisesRegex(ValueError, "does not match audit result not_found"):
            review_audit.validate_analysis(*case)

    def test_wrong_advisory_count_is_rejected(self):
        case = self.build_case(
            candidate_status="advisory",
            candidate_extra=self.ADVISORY,
            coverage_status="not_found",
            advisory_count=0,
        )
        with self.assertRaisesRegex(ValueError, "advisory_count"):
            review_audit.validate_analysis(*case)


if __name__ == "__main__":
    unittest.main()
