import csv
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "secure-code-review" / "scripts"))

import sast_triage  # noqa: E402

SOURCE = '''import hashlib
import logging
logger = logging.getLogger(__name__)


def fallback(o):
    try:
        return o.isoformat()
    except Exception:
        return str(o)


def strict(o):
    try:
        return o.isoformat()
    except Exception as exc:
        logger.error("fail: %s", exc)
        raise


def file_id(name):
    return hashlib.md5(name.encode()).hexdigest()
'''

ISSUES = [
    ("1", "부적절한 예외 처리", "app/a.py", "9"),
    ("2", "부적절한 예외 처리", "app/a.py", "16"),
    ("3", "취약한 암호화 알고리즘 사용", "app/a.py", "22"),
]


class SastTriageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        (root / "app").mkdir()
        (root / "app" / "a.py").write_text(SOURCE, encoding="utf-8")
        with open(root / "issue.tsv", "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh, delimiter="\t")
            w.writerow(["no", "이슈이름", "파일경로", "줄번호"])
            w.writerows(ISSUES)
        self.root = root

    def tearDown(self):
        self.tmp.cleanup()

    def test_reports_which_issues_the_skill_finds_without_the_issue_list(self):
        with open(self.root / "issue.tsv", "a", encoding="utf-8", newline="") as fh:
            csv.writer(fh, delimiter="\t").writerow(["4", "널 포인터 역참조", "app/a.py", "22"])

        rows = sast_triage.triage(self.root / "issue.tsv", self.root)

        self.assertEqual([r["단독탐지"] for r in rows], ["O", "O", "O", "X"])

    def test_draft_verdicts(self):
        rows = sast_triage.triage(self.root / "issue.tsv", self.root)
        by_no = {r["no"]: r for r in rows}
        self.assertEqual(by_no["1"]["판정초안"], "개선권고")
        self.assertEqual(by_no["1"]["rule_id"], "improper-exception-handling")
        self.assertEqual(by_no["1"]["control_id"], "improper-exception-handling")
        self.assertEqual(by_no["2"]["판정초안"], "오탐")
        self.assertIn("fail-closed", by_no["2"]["근거"])
        self.assertEqual(by_no["2"]["rule_id"], "improper-exception-handling")
        self.assertEqual(by_no["3"]["판정초안"], "개선권고")
        self.assertEqual(by_no["3"]["control_id"], "weak-cryptography")
        self.assertIn("syntactic", by_no["3"]["근거"])

    def test_golden_scoring(self):
        rows = sast_triage.triage(self.root / "issue.tsv", self.root)
        golden = {"1": "개선권고", "2": "개선권고", "3": "확정(재검토 추가발견)"}
        score = sast_triage.score(rows, golden)
        self.assertEqual(score["agree"], 1)
        self.assertEqual(score["total"], 3)
        self.assertEqual(score["matrix"][("부적절한 예외 처리", "개선권고", "오탐")], 1)
        self.assertEqual(score["matrix"][("취약한 암호화 알고리즘 사용", "확정", "개선권고")], 1)


if __name__ == "__main__":
    unittest.main()


class SastTriageLayerTest(SastTriageTest):
    SOURCE2 = '''import logging
logger = logging.getLogger(__name__)


def strict(o):
    try:
        return o.isoformat()
    except Exception as exc:
        logger.error("fail: %s", exc)
        raise


def lookup(d):
    v = d.get("k")
    if v is None:
        return 0
    return v.count
'''

    def setUp(self):
        super().setUp()
        (self.root / "app" / "b.py").write_text(self.SOURCE2, encoding="utf-8")
        with open(self.root / "issue2.tsv", "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh, delimiter="\t")
            w.writerow(["no", "이슈이름", "파일경로", "줄번호"])
            w.writerows([("1", "부적절한 예외 처리", "app/b.py", "8"), ("2", "널 포인터 역참조", "app/b.py", "14")])

    def test_draft_verdicts(self):
        rows = {r["no"]: r for r in sast_triage.triage(self.root / "issue2.tsv", self.root)}
        self.assertEqual(rows["1"]["판정초안"], "오탐")
        self.assertIn("syntactic", rows["1"]["근거"])
        self.assertEqual(rows["2"]["판정초안"], "오탐")

    def test_golden_scoring(self):
        pass


class SastTriageSpanTest(SastTriageTest):
    SOURCE3 = '''import os
import hashlib
BASE = "/d"


def _store(project_id, name):
    d = os.path.join(BASE, project_id)
    os.makedirs(d)
    return d


def file_id(name):
    return hashlib.md5(name.encode()).hexdigest()


@router.post("/f")
async def upload(project_id: str, name: str):
    return _store(project_id, name)
'''

    def setUp(self):
        super().setUp()
        (self.root / "app" / "c.py").write_text(self.SOURCE3, encoding="utf-8")
        with open(self.root / "issue3.tsv", "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh, delimiter="\t")
            w.writerow(["no", "이슈이름", "파일경로", "줄번호"])
            w.writerows([("1", "경로 조작 및 자원 삽입", "app/c.py", "8"), ("2", "취약한 암호화 알고리즘 사용", "app/c.py", "13")])

    def test_cross_function_evidence_matches_only_its_sink(self):
        rows = {r["no"]: r for r in sast_triage.triage(self.root / "issue3.tsv", self.root)}
        self.assertEqual(rows["1"]["판정초안"], "검토필요")
        self.assertEqual(rows["1"]["rule_id"], "path-traversal-resource-injection")
        self.assertEqual(rows["2"]["판정초안"], "개선권고")
        self.assertEqual(rows["2"]["rule_id"], "weak-cryptography")

    def test_draft_verdicts(self):
        pass

    def test_golden_scoring(self):
        pass

