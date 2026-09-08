import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = (
    ROOT / "skills" / "secure-code-review" / "scripts" / "review_app.py"
)
PLANNER = ROOT / "skills" / "secure-code-review" / "scripts" / "review_plan.py"
SPEC = importlib.util.spec_from_file_location("review_app", MODULE_PATH)
review_app = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(review_app)


class ReviewAppTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name) / "repo"
        self.repo.mkdir()
        self.source = self.repo / "app.py"
        self.source.write_text(
            "def find_user(request, connection):\n"
            "    username = request.args['username']\n"
            "    query = f\"SELECT * FROM users WHERE name = '{username}'\"\n"
            "    return connection.execute(query).fetchall()\n",
            encoding="utf-8",
        )
        # A second file supplies a non-SQL candidate so advisory dispositions
        # have something to attach to; app.py stays byte-identical.
        self.helper = self.repo / "helpers.py"
        self.helper.write_text(
            "def refresh(store):\n"
            "    try:\n"
            "        store.reload()\n"
            "    except Exception:\n"
            "        pass\n",
            encoding="utf-8",
        )
        self.old_text = (
            "    query = f\"SELECT * FROM users WHERE name = '{username}'\"\n"
            "    return connection.execute(query).fetchall()\n"
        )
        self.new_text = (
            "    query = \"SELECT * FROM users WHERE name = ?\"\n"
            "    return connection.execute(query, (username,)).fetchall()\n"
        )
        self.input_path = self.repo / "findings.json"
        self.input_path.write_text(
            json.dumps(
                {
                    "title": "Fixture review",
                    "findings": [
                        {
                            "id": "SQL-001",
                            "severity": "high",
                            "category": "SQL 삽입",
                            "title": "사용자 입력으로 SQL 문자열 조립",
                            "file": "app.py",
                            "language": "python",
                            "start_line": 3,
                            "end_line": 4,
                            "evidence": "request.args → f-string → execute",
                            "attack_scenario": "조작된 username이 SQL 구문을 변경함",
                            "impact": "인증 우회 또는 데이터 노출",
                            "reason": "값을 SQL 구문과 분리해야 함",
                            "bases": [
                                {
                                    "control_id": "sql-injection",
                                    "guide_id": "software-security-guide-2021",
                                    "guide": "소프트웨어 보안약점 진단가이드 2021",
                                    "control": "입력데이터 검증 및 표현 1",
                                    "title": "SQL 삽입",
                                    "reference": "references/diagnosis-design.md",
                                    "applicability": "common",
                                    "languages": ["*"],
                                },
                                {
                                    "control_id": "sql-injection",
                                    "guide_id": "python-secure-coding-guide-2022",
                                    "guide": "Python 시큐어코딩 가이드 2022",
                                    "control": "입력데이터 검증 및 표현 1",
                                    "title": "SQL 삽입",
                                    "reference": "references/checklist.md",
                                    "applicability": "language-specific",
                                    "languages": ["python"],
                                }
                            ],
                            "as_is": self.old_text,
                            "to_be": self.new_text,
                            "patch": {
                                "old_text": self.old_text,
                                "new_text": self.new_text,
                            },
                            "verification": ["python -m unittest"],
                        }
                    ],
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        subprocess.run(["git", "-C", str(self.repo), "add", "app.py"], check=True)
        self.audit_path = Path(self.temp.name) / "audit.json"
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        self.complete_audit(payload, "sql-injection")
        self.input_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def prepare(self):
        session = Path(self.temp.name) / "session"
        return review_app.prepare_session(
            self.repo, self.input_path, session, self.audit_path
        )

    def advisory_capable_controls(self, count=1):
        """Control IDs of manifest candidates usable for advisory dispositions."""
        manifest = json.loads(self.audit_path.read_text(encoding="utf-8"))
        seen = []
        for candidate in manifest["candidates"]:
            control_id = candidate["control_id"]
            if control_id != "sql-injection" and control_id not in seen:
                seen.append(control_id)
            if len(seen) == count:
                break
        return tuple(seen)

    def advisory_capable_control(self):
        return self.advisory_capable_controls(1)[0]

    def complete_audit(self, payload, found_control=None, needs_review_control=None,
                       advisory_controls=()):
        paths = [self.source, self.helper]
        typescript = self.repo / "tree.ts"
        if typescript.exists():
            paths.append(typescript)
        manifest = review_app.build_manifest(paths)
        self.audit_path.write_text(json.dumps(manifest, ensure_ascii=False), encoding="utf-8")
        plan = json.loads(
            subprocess.run(
                [sys.executable, str(PLANNER), *map(str, paths)],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
        )
        template = review_app.build_template(manifest, plan)
        payload["scope"] = manifest["scope"]
        payload["coverage"] = template["coverage"]
        controls = {item["control_id"]: item for item in manifest["controls"]}
        for item in payload["coverage"]:
            if item["status"] == "pending":
                item["status"] = "not_found"
                item["reviewed_files"] = [value["path"] for value in manifest["files"]]
                item["evidence"] = "Fixture source, sink, guard, and framework surface review completed."
                item["reason"] = "No unsafe fixture path remained after candidate disposition."
            if item["control_id"] == found_control:
                item["status"] = "found"
                item["evidence"] = "Fixture request source reaches the selected security-sensitive sink."
                item["reason"] = "The selected fixture path violates the mapped security property."
                item["finding_ids"] = ["SQL-001"]
            if item["control_id"] == needs_review_control:
                item["status"] = "needs_review"
                item["evidence"] = "Repository evidence does not include the external enforcement point."
                item["reason"] = "Runtime gateway behavior is required to finalize this control."
                item["finding_ids"] = []
        candidate_dispositions = []
        advisory_counts = {}
        for candidate in manifest["candidates"]:
            control_id = candidate["control_id"]
            if control_id in advisory_controls:
                advisory_counts[control_id] = advisory_counts.get(control_id, 0) + 1
                candidate_dispositions.append({
                    "candidate_id": candidate["id"],
                    "status": "advisory",
                    "severity": "high" if control_id == advisory_controls[0] else "low",
                    "advisory_action": "광범위 except 를 구체 예외로 한정",
                    "guide_basis": ["에러처리 3"],
                    "evidence": "가이드 위반이지만 악용 경로는 확인되지 않았다 (근거 20자 이상).",
                    "finding_ids": [],
                })
                continue
            confirmed = control_id == found_control
            candidate_dispositions.append({
                "candidate_id": candidate["id"],
                "status": "confirmed" if confirmed else "false_positive",
                "severity": "high" if confirmed else "low",
                "evidence": (
                    "The fixture data flow reaches the finding sink without the required control."
                    if confirmed else
                    "The indexed token is not connected to an attacker-controlled source and dangerous sink."
                ),
                "finding_ids": ["SQL-001"] if confirmed else [],
            })
        for item in payload["coverage"]:
            item["advisory_count"] = advisory_counts.get(item["control_id"], 0)
        manual_dispositions = []
        for control_id, control in controls.items():
            if not control["applicable"]:
                continue
            status = "found" if control_id == found_control else "needs_review" if control_id == needs_review_control else "passed"
            manual_dispositions.append({
                "check_id": control["manual_check_id"],
                "status": status,
                "severity": "high" if status == "found" else "low",
                "reviewed_scope_sha256": control["applicable_files_sha256"],
                "evidence": "The complete sealed fixture file set was traced for sources, protections, and sinks.",
                "traces": ["fixture entry point → validation or guard → security-sensitive operation"],
                "finding_ids": ["SQL-001"] if status == "found" else [],
            })
        payload["analysis"] = {
            "manifest_sha256": manifest["manifest_sha256"],
            "inventory_sha256": manifest["inventory_sha256"],
            "candidate_dispositions": candidate_dispositions,
            "manual_check_dispositions": manual_dispositions,
            "scope_gap_dispositions": [],
        }

    def retarget_coverage(self, payload, control_id):
        self.complete_audit(payload, control_id)

    def test_session_exposes_advisories(self):
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        self.complete_audit(payload, found_control="sql-injection")
        control = self.advisory_capable_control()
        self.complete_audit(payload, found_control="sql-injection",
                            advisory_controls=(control,))
        self.input_path.write_text(json.dumps(payload), encoding="utf-8")
        review = review_app.load_session(self.prepare())

        self.assertTrue(review["advisories"])
        row = review["advisories"][0]
        self.assertEqual(row["control_id"], control)
        self.assertTrue(row["action"])
        self.assertTrue(row["guide_basis"])
        self.assertEqual(row["severity"], "high")

    def test_advisories_are_sorted_by_severity(self):
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        self.complete_audit(payload, found_control="sql-injection")
        controls = self.advisory_capable_controls(count=2)
        self.complete_audit(payload, found_control="sql-injection",
                            advisory_controls=controls)
        self.input_path.write_text(json.dumps(payload), encoding="utf-8")
        review = review_app.load_session(self.prepare())

        ranks = [review_app.SEVERITY_RANK[row["severity"]] for row in review["advisories"]]
        self.assertEqual(ranks, sorted(ranks))

    def test_advisory_only_control_reports_advisory_count(self):
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        self.complete_audit(payload, found_control="sql-injection")
        control = self.advisory_capable_control()
        self.complete_audit(payload, found_control="sql-injection",
                            advisory_controls=(control,))
        self.input_path.write_text(json.dumps(payload), encoding="utf-8")
        review = review_app.load_session(self.prepare())

        row = next(item for item in review["coverage"] if item["control_id"] == control)
        self.assertEqual(row["status"], "not_found")
        self.assertGreater(row["advisory_count"], 0)

    def test_prepare_and_apply_exact_patch(self):
        session = self.prepare()
        result = review_app.apply_findings(session, ["SQL-001"])

        self.assertEqual(result["applied"], ["SQL-001"])
        self.assertIn(self.new_text, self.source.read_text(encoding="utf-8"))
        review = review_app.load_session(session)
        self.assertEqual(review["findings"][0]["decision"], "applied")

    def test_requires_complete_finalized_coverage(self):
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        payload["coverage"].pop()
        self.input_path.write_text(json.dumps(payload), encoding="utf-8")

        with self.assertRaisesRegex(review_app.ReviewError, "complete 49-control catalog"):
            self.prepare()

    def test_refuses_pending_coverage_status(self):
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        payload["coverage"][0]["status"] = "pending"
        self.input_path.write_text(json.dumps(payload), encoding="utf-8")

        with self.assertRaisesRegex(review_app.ReviewError, "completed coverage status"):
            self.prepare()

    def test_refuses_undispositioned_audit_candidate(self):
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        payload["analysis"]["candidate_dispositions"].pop()
        self.input_path.write_text(json.dumps(payload), encoding="utf-8")

        with self.assertRaisesRegex(review_app.ReviewError, "undispositioned audit candidates"):
            self.prepare()

    def test_refuses_not_found_that_skipped_a_file_the_control_touched(self):
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        manifest = json.loads(self.audit_path.read_text(encoding="utf-8"))
        control = self.advisory_capable_control()
        touched = next(item["file"] for item in manifest["candidates"] if item["control_id"] == control)
        row = next(item for item in payload["coverage"] if item["control_id"] == control)
        self.assertEqual(row["status"], "not_found")
        row["reviewed_files"] = [value for value in row["reviewed_files"] if value != touched]
        self.input_path.write_text(json.dumps(payload), encoding="utf-8")

        with self.assertRaisesRegex(review_app.ReviewError, f"not_found.*{touched}"):
            self.prepare()

    def test_refuses_unfinished_manual_control_check(self):
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        payload["analysis"]["manual_check_dispositions"].pop()
        self.input_path.write_text(json.dumps(payload), encoding="utf-8")

        with self.assertRaisesRegex(review_app.ReviewError, "unfinished manual control checks"):
            self.prepare()

    def test_prepares_coverage_only_review_without_findings(self):
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        payload["findings"] = []
        self.complete_audit(payload)
        self.input_path.write_text(json.dumps(payload), encoding="utf-8")

        session = self.prepare()
        review = review_app.load_session(session)

        self.assertEqual(review["findings"], [])
        self.assertEqual(review["coverage_summary"]["total"], 49)
        self.assertEqual(review["coverage_summary"]["found"], 0)

    def test_preserves_needs_review_coverage(self):
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        self.complete_audit(
            payload,
            found_control="sql-injection",
            needs_review_control="missing-authentication-attempt-limit",
        )
        self.input_path.write_text(json.dumps(payload), encoding="utf-8")

        session = self.prepare()
        review = review_app.load_session(session)

        self.assertEqual(review["coverage_summary"]["needs_review"], 1)

    def test_prepare_builds_aligned_split_diff_with_context(self):
        session = self.prepare()
        finding = review_app.load_session(session)["findings"][0]

        self.assertEqual(len(finding["diff_rows"]), 4)
        self.assertEqual(finding["diff_rows"][0]["old"]["line"], 1)
        self.assertEqual(finding["diff_rows"][0]["old"]["kind"], "context")
        self.assertEqual(finding["diff_rows"][2]["old"]["line"], 3)
        self.assertEqual(finding["diff_rows"][2]["old"]["kind"], "delete")
        self.assertEqual(finding["diff_rows"][2]["new"]["line"], 3)
        self.assertEqual(finding["diff_rows"][2]["new"]["kind"], "insert")

    def test_split_diff_aligns_insertions_and_following_line_numbers(self):
        rows = review_app.build_diff_rows(
            "one\ntwo\nthree\nfour\nfive\n",
            3,
            3,
            "three\nthree-and-a-half\n",
            context_lines=1,
        )

        self.assertEqual(rows[0]["old"]["line"], 2)
        self.assertEqual(rows[1]["old"]["kind"], "context")
        self.assertEqual(rows[2]["old"]["kind"], "empty")
        self.assertEqual(rows[2]["new"]["kind"], "insert")
        self.assertEqual(rows[3]["old"]["line"], 4)
        self.assertEqual(rows[3]["new"]["line"], 5)

    def test_refuses_stale_file(self):
        session = self.prepare()
        self.source.write_text(
            self.source.read_text(encoding="utf-8") + "# concurrent edit\n",
            encoding="utf-8",
        )

        with self.assertRaisesRegex(review_app.ReviewError, "changed after"):
            review_app.apply_findings(session, ["SQL-001"])

    def test_refuses_path_outside_repository(self):
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        payload["findings"][0]["file"] = "../outside.py"
        self.input_path.write_text(json.dumps(payload), encoding="utf-8")

        with self.assertRaisesRegex(review_app.ReviewError, "unsafe finding path"):
            self.prepare()

    def test_refuses_mismatched_as_is(self):
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        payload["findings"][0]["as_is"] = "different\n"
        self.input_path.write_text(json.dumps(payload), encoding="utf-8")

        with self.assertRaisesRegex(review_app.ReviewError, "as_is must exactly match"):
            self.prepare()

    def test_non_python_finding_is_reviewable_but_not_applicable(self):
        typescript = self.repo / "tree.ts"
        typescript.write_text("export const value = 1\n", encoding="utf-8")
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        finding = payload["findings"][0]
        finding["file"] = "tree.ts"
        finding["language"] = "typescript"
        finding["start_line"] = 1
        finding["end_line"] = 1
        finding["as_is"] = "export const value = 1\n"
        finding["to_be"] = "export const value = 2\n"
        finding["patch"] = {
            "old_text": finding["as_is"],
            "new_text": finding["to_be"],
        }
        finding["bases"] = [
            {
                "control_id": "improper-security-input",
                "guide_id": "software-security-guide-2021",
                "guide": "소프트웨어 보안약점 진단가이드 2021",
                "control": "입력데이터 검증 및 표현 15",
                "title": "보안기능 결정에 사용되는 부적절한 입력값",
                "reference": "references/diagnosis-implementation-a.md",
                "applicability": "common",
                "languages": ["*"],
            }
        ]
        self.retarget_coverage(payload, "improper-security-input")
        coverage = next(
            item for item in payload["coverage"]
            if item["control_id"] == "improper-security-input"
        )
        coverage["matched_languages"].append("typescript")
        software_basis = next(
            basis for basis in coverage["bases"]
            if basis["guide_id"] == "software-security-guide-2021"
        )
        software_basis["matched_languages"].append("typescript")
        self.input_path.write_text(json.dumps(payload), encoding="utf-8")

        session = self.prepare()
        normalized = review_app.load_session(session)["findings"][0]

        self.assertEqual(normalized["language"], "typescript")
        self.assertFalse(normalized["apply_supported"])
        self.assertEqual(normalized["patch_validator"], None)
        with self.assertRaisesRegex(review_app.ReviewError, "no configured patch validator"):
            review_app.apply_findings(session, ["SQL-001"])

    def test_refuses_python_guide_for_non_python_finding(self):
        typescript = self.repo / "tree.ts"
        typescript.write_text("export const value = 1\n", encoding="utf-8")
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        finding = payload["findings"][0]
        finding.update(
            {
                "file": "tree.ts",
                "language": "typescript",
                "start_line": 1,
                "end_line": 1,
                "as_is": "export const value = 1\n",
                "to_be": "export const value = 2\n",
                "patch": None,
            }
        )
        python_basis = next(
            basis for basis in finding["bases"]
            if basis["guide_id"] == "python-secure-coding-guide-2022"
        )
        python_basis["languages"] = ["typescript"]
        self.input_path.write_text(json.dumps(payload), encoding="utf-8")

        with self.assertRaisesRegex(review_app.ReviewError, "Python guide must be"):
            self.prepare()

    def test_merges_multiple_guide_bases_into_one_finding(self):
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        payload["findings"][0]["bases"].append(
            {
                "control_id": "sql-injection",
                "guide_id": "software-security-guide-2021",
                "guide": "소프트웨어 보안약점 진단가이드 2021",
                "control": "입력데이터 검증 및 표현 1",
                "title": "SQL 삽입",
                "reference": "references/diagnosis-design.md",
                "applicability": "common",
                "languages": ["*"],
            }
        )
        self.input_path.write_text(json.dumps(payload), encoding="utf-8")

        session = self.prepare()
        finding = review_app.load_session(session)["findings"][0]

        self.assertEqual(len(finding["bases"]), 2)
        self.assertEqual(
            finding["guide_ids"],
            ["python-secure-coding-guide-2022", "software-security-guide-2021"],
        )
        self.assertEqual(finding["applicability"], ["common", "language-specific"])

    def test_refuses_interactive_finding_without_patch(self):
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        payload["findings"][0]["patch"] = None
        self.input_path.write_text(json.dumps(payload), encoding="utf-8")

        with self.assertRaisesRegex(review_app.ReviewError, "patch is required"):
            self.prepare()

    def test_refuses_prose_or_invalid_python_replacement(self):
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        finding = payload["findings"][0]
        finding["to_be"] = "SQL 문자열을 안전하게 변경하십시오.\n"
        finding["patch"]["new_text"] = finding["to_be"]
        self.input_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

        with self.assertRaisesRegex(review_app.ReviewError, "does not produce valid Python"):
            self.prepare()

    def test_refuses_no_op_replacement(self):
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        finding = payload["findings"][0]
        finding["to_be"] = finding["as_is"]
        finding["patch"]["new_text"] = finding["as_is"]
        self.input_path.write_text(json.dumps(payload), encoding="utf-8")

        with self.assertRaisesRegex(review_app.ReviewError, "must change"):
            self.prepare()

    def test_refuses_symlink_target(self):
        link = self.repo / "link.py"
        link.symlink_to(self.source)
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        payload["findings"][0]["file"] = "link.py"
        self.input_path.write_text(json.dumps(payload), encoding="utf-8")

        with self.assertRaisesRegex(review_app.ReviewError, "must not contain symlinks"):
            self.prepare()

    def test_refuses_git_ignored_untracked_target(self):
        subprocess.run(
            ["git", "-C", str(self.repo), "rm", "--cached", "-q", "app.py"],
            check=True,
        )
        (self.repo / ".gitignore").write_text("app.py\n", encoding="utf-8")

        with self.assertRaisesRegex(review_app.ReviewError, "stale or incomplete"):
            self.prepare()

    def test_keeps_tracked_target_even_if_later_ignore_rule_matches(self):
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        subprocess.run(["git", "-C", str(self.repo), "add", "app.py"], check=True)
        (self.repo / ".gitignore").write_text("app.py\n", encoding="utf-8")

        session = self.prepare()

        finding = review_app.load_session(session)["findings"][0]
        self.assertEqual(finding["file"], "app.py")

    def test_refuses_git_metadata_target(self):
        git_hook = self.repo / ".git" / "hooks" / "hook.py"
        git_hook.parent.mkdir(parents=True, exist_ok=True)
        git_hook.write_text(self.source.read_text(encoding="utf-8"), encoding="utf-8")
        payload = json.loads(self.input_path.read_text(encoding="utf-8"))
        payload["findings"][0]["file"] = ".git/hooks/hook.py"
        self.input_path.write_text(json.dumps(payload), encoding="utf-8")

        with self.assertRaisesRegex(review_app.ReviewError, "must not target Git metadata"):
            self.prepare()


class SemanticGateIntegrationTest(unittest.TestCase):
    """prepare_session must refuse packed-control findings the analyzer never proved."""

    NULL_SOURCE = (
        "def report_owner(registry, key):\n"
        "    entry = registry.one_or_none(key)\n"
        "    return entry.owner\n"
    )

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name) / "repo"
        self.repo.mkdir()
        self.source = self.repo / "app.py"
        self.source.write_text(self.NULL_SOURCE, encoding="utf-8")
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        subprocess.run(["git", "-C", str(self.repo), "add", "app.py"], check=True)
        self.audit_path = Path(self.temp.name) / "audit.json"
        self.input_path = self.repo / "findings.json"

    def tearDown(self):
        self.temp.cleanup()

    def build_payload(self, *, sink_line, start_line, end_line, source_line=2):
        as_is = "".join(
            self.NULL_SOURCE.splitlines(keepends=True)[start_line - 1 : end_line]
        )
        finding = {
            "id": "NPE-001",
            "severity": "medium",
            "category": "Null Pointer 역참조",
            "title": "None 가능 값을 검사 없이 역참조",
            "file": "app.py",
            "language": "python",
            "start_line": start_line,
            "end_line": end_line,
            "evidence": "one_or_none() → 검사 없음 → entry.owner",
            "reason": "역참조 전에 None 검사가 필요함",
            "bases": [
                {
                    "control_id": "null-pointer-dereference",
                    "guide_id": "software-security-guide-2021",
                    "guide": "소프트웨어 보안약점 진단가이드 2021",
                    "control": "코드오류 1",
                    "title": "Null Pointer 역참조",
                    "applicability": "language-conditioned",
                    "languages": [
                        "python", "c", "cpp", "objective-c", "java", "kotlin",
                        "csharp", "go", "swift", "javascript", "typescript",
                        "ruby", "php",
                    ],
                },
                {
                    "control_id": "null-pointer-dereference",
                    "guide_id": "python-secure-coding-guide-2022",
                    "guide": "Python 시큐어코딩 가이드 2022",
                    "control": "코드오류 1",
                    "title": "Null Pointer 역참조",
                    "applicability": "language-specific",
                    "languages": ["python"],
                },
            ],
            "as_is": as_is,
            "to_be": as_is.replace("return entry.owner", "return getattr(entry, 'owner', None)"),
            "patch": None,
            "flow": {
                "source": {"line": source_line},
                "sink": {"line": sink_line, "kind": "attribute"},
                "guards": [],
                "unguarded_path": "one_or_none result reaches attribute access with no None check",
            },
        }
        finding["patch"] = {"old_text": finding["as_is"], "new_text": finding["to_be"]}
        payload = {"title": "Gate fixture", "findings": [finding]}
        manifest = review_app.build_manifest([self.source])
        self.audit_path.write_text(json.dumps(manifest, ensure_ascii=False), encoding="utf-8")
        plan = json.loads(
            subprocess.run(
                [sys.executable, str(PLANNER), str(self.source)],
                check=True, capture_output=True, text=True,
            ).stdout
        )
        template = review_app.build_template(manifest, plan)
        payload["scope"] = manifest["scope"]
        payload["coverage"] = template["coverage"]
        for item in payload["coverage"]:
            if item["status"] != "pending":
                continue
            item["reviewed_files"] = [value["path"] for value in manifest["files"]]
            item["advisory_count"] = 0
            if item["control_id"] == "null-pointer-dereference":
                item["status"] = "found"
                item["evidence"] = "Optional query result reaches an attribute dereference."
                item["reason"] = "The analyzer proved an unguarded source-to-sink path."
                item["finding_ids"] = ["NPE-001"]
            else:
                item["status"] = "not_found"
                item["evidence"] = "Fixture source, sink, and guard surfaces were reviewed."
                item["reason"] = "No unsafe fixture path remained after candidate disposition."
        payload["analysis"] = {
            "manifest_sha256": manifest["manifest_sha256"],
            "inventory_sha256": manifest["inventory_sha256"],
            "candidate_dispositions": [
                {
                    "candidate_id": candidate["id"],
                    "status": "confirmed" if candidate["control_id"] == "null-pointer-dereference" else "false_positive",
                    "severity": "high" if candidate["control_id"] == "null-pointer-dereference" else "low",
                    "evidence": (
                        "The analyzer proved the unguarded Optional path to this dereference."
                        if candidate["control_id"] == "null-pointer-dereference" else
                        "The indexed token is not connected to an attacker-controlled source and sink."
                    ),
                    "finding_ids": ["NPE-001"] if candidate["control_id"] == "null-pointer-dereference" else [],
                }
                for candidate in manifest["candidates"]
            ],
            "manual_check_dispositions": [
                {
                    "check_id": control["manual_check_id"],
                    "status": "found" if control["control_id"] == "null-pointer-dereference" else "passed",
                    "severity": "high" if control["control_id"] == "null-pointer-dereference" else "low",
                    "reviewed_scope_sha256": control["applicable_files_sha256"],
                    "evidence": "The complete sealed fixture file set was traced for sources and sinks.",
                    "traces": ["fixture entry point → guard or none → security-sensitive operation"],
                    "finding_ids": ["NPE-001"] if control["control_id"] == "null-pointer-dereference" else [],
                }
                for control in manifest["controls"] if control["applicable"]
            ],
            "scope_gap_dispositions": [],
        }
        self.input_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        return payload

    def prepare(self):
        session = Path(self.temp.name) / "session"
        return review_app.prepare_session(self.repo, self.input_path, session, self.audit_path)

    def test_analyzer_proven_null_finding_is_accepted_and_labelled(self):
        self.build_payload(sink_line=3, start_line=2, end_line=3)

        session = self.prepare()
        review = json.loads((session / "review.json").read_text(encoding="utf-8"))

        self.assertEqual(review["findings"][0]["verification_method"], "analyzer")
        self.assertEqual(review["findings"][0]["flow"]["sink"]["line"], 3)

    def test_arbitrary_line_null_finding_is_rejected(self):
        # Line 1 is the `def` statement: no dereference sink exists there.
        self.build_payload(sink_line=1, start_line=1, end_line=3)

        with self.assertRaisesRegex(review_app.ReviewError, "no attribute sink node exists"):
            self.prepare()

    def test_unproven_source_line_is_rejected_with_needs_review_instruction(self):
        self.build_payload(sink_line=3, start_line=2, end_line=3, source_line=1)

        with self.assertRaisesRegex(review_app.ReviewError, "needs_review"):
            self.prepare()


if __name__ == "__main__":
    unittest.main()
