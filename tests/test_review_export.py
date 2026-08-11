import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "secure-code-review" / "scripts"))

from review_export import export_review  # noqa: E402

REVIEW = {
    "title": "테스트 리뷰",
    "repo_name": "sample",
    "coverage": [
        {
            "control_id": "improper-exception-handling",
            "category": "에러처리",
            "title": "부적절한 예외 처리",
            "status": "found",
            "advisory_count": 2,
            "finding_ids": ["SCR-001"],
        },
        {
            "control_id": "sql-injection",
            "category": "입력데이터 검증 및 표현",
            "title": "SQL 삽입",
            "status": "not_found",
            "advisory_count": 0,
            "finding_ids": [],
        },
    ],
    "findings": [
        {
            "id": "SCR-001",
            "severity": "critical",
            "title": "락 획득 실패 시 fail-open",
            "file": "utils/cache_client.py",
            "start_line": 237,
            "end_line": 239,
            "category": "에러처리",
            "evidence": "예외 발생 시 True 를 반환해 임계구역에 진입한다.",
            "as_is": "except Exception:\n    return True\n",
            "to_be": "except OSError as exc:\n    raise RuntimeError(name) from exc\n",
            "reason": "fail-closed 로 전환해 락 없이 진입하는 경로를 제거한다.",
        }
    ],
    "advisories": [
        {
            "id": "EV-1",
            "control_id": "improper-exception-handling",
            "title": "부적절한 예외 처리",
            "category": "에러처리",
            "file": "utils/cache.py",
            "start_line": 44,
            "end_line": 44,
            "severity": "low",
            "action": "광범위 except 를 구체 예외로 한정",
            "guide_basis": ["에러처리 3"],
            "evidence": "except Exception 이 모든 실패를 동일하게 처리한다.",
        },
        {
            "id": "EV-2",
            "control_id": "improper-exception-handling",
            "title": "부적절한 예외 처리",
            "category": "에러처리",
            "file": "utils/cache.py",
            "start_line": 88,
            "end_line": 88,
            "severity": "medium",
            "action": "예외 무음 삼킴을 로깅으로 대체",
            "guide_basis": ["에러처리 3"],
            "evidence": "except 블록이 pass 로 종료된다.",
        },
    ],
}


class ExportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_tsv_has_one_row_per_finding_and_advisory(self):
        export_review(REVIEW, self.out)
        lines = (self.out / "findings.tsv").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 4)  # header + 1 finding + 2 advisories

    def test_tsv_header_matches_the_agreed_columns(self):
        export_review(REVIEW, self.out)
        header = (self.out / "findings.tsv").read_text(encoding="utf-8").splitlines()[0]
        self.assertEqual(
            header.split("\t"),
            ["no", "판정", "위험도", "이슈이름", "파일경로", "줄번호", "링크", "조치"],
        )

    def test_findings_sort_before_advisories(self):
        export_review(REVIEW, self.out)
        rows = (self.out / "findings.tsv").read_text(encoding="utf-8").splitlines()[1:]
        self.assertEqual([row.split("\t")[1] for row in rows], ["확정", "개선권고", "개선권고"])

    def test_tab_and_newline_in_a_field_are_neutralised(self):
        review = json.loads(json.dumps(REVIEW))
        review["advisories"][0]["action"] = "탭\t포함\n줄바꿈"
        export_review(review, self.out)
        lines = (self.out / "findings.tsv").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 4)
        self.assertEqual(len(lines[2].split("\t")), 8)

    def test_markdown_has_summary_and_asis_tobe(self):
        export_review(REVIEW, self.out)
        text = (self.out / "SECURE-REVIEW.md").read_text(encoding="utf-8")
        self.assertIn("| **확정** | 1 |", text)
        self.assertIn("| **개선권고** | 2 |", text)
        self.assertIn("**AS-IS**", text)
        self.assertIn("**TO-BE**", text)
        self.assertIn("utils/cache_client.py:237", text)

    def test_markdown_groups_advisories_by_file(self):
        export_review(REVIEW, self.out)
        text = (self.out / "SECURE-REVIEW.md").read_text(encoding="utf-8")
        self.assertIn("### `utils/cache.py`", text)

    def test_returns_both_paths(self):
        result = export_review(REVIEW, self.out)
        self.assertEqual(sorted(result), ["markdown", "tsv"])
        self.assertTrue(result["tsv"].exists())
        self.assertTrue(result["markdown"].exists())

    def test_empty_review_still_exports(self):
        result = export_review({"title": "t", "repo_name": "r"}, self.out)
        text = result["markdown"].read_text(encoding="utf-8")
        self.assertIn("확정된 취약점이 없습니다", text)
        self.assertIn("개선권고 항목이 없습니다", text)
        lines = result["tsv"].read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1)


if __name__ == "__main__":
    unittest.main()
