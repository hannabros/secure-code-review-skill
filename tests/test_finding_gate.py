import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "secure-code-review" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import rule_packs  # noqa: E402
from finding_gate import GateError, _sink_node_exists, gate_findings  # noqa: E402

VULNERABLE = (
    "def report_owner(registry, key):\n"
    "    entry = registry.one_or_none(key)\n"
    "    return entry.owner\n"
)


def make_finding(**overrides):
    finding = {
        "id": "F-1",
        "file": "app.py",
        "start_line": 3,
        "end_line": 3,
        "bases": [{"control_id": "null-pointer-dereference"}],
        "flow": {
            "source": {"line": 2},
            "sink": {"line": 3, "kind": "attribute"},
            "guards": [],
            "unguarded_path": "one_or_none result dereferenced without a None check",
        },
    }
    finding.update(overrides)
    return finding


def make_manifest(evidence_sink=3, evidence_source=2):
    return {
        "candidates": [
            {
                "kind": "python-analyzer",
                "control_id": "null-pointer-dereference",
                "file": "app.py",
                "evidence": {
                    "rule_id": "null-pointer-dereference",
                    "source": {"line": evidence_source, "desc": ".one_or_none() may return None"},
                    "sink": {"line": evidence_sink, "kind": "attribute", "desc": "entry deref"},
                    "guards": [],
                    "unguarded_path": "...",
                    "confidence": "medium",
                    "method": "python-analyzer",
                },
            }
        ]
    }


class FindingGateTest(unittest.TestCase):
    def setUp(self):
        self.packs = rule_packs.load_packs()
        self.tempdir = tempfile.TemporaryDirectory()
        self.repo_root = Path(self.tempdir.name)
        (self.repo_root / "app.py").write_text(VULNERABLE, encoding="utf-8")

    def tearDown(self):
        self.tempdir.cleanup()

    def test_analyzer_proven_finding_passes(self):
        finding = make_finding()
        gate_findings([finding], make_manifest(), self.repo_root, self.packs)
        self.assertEqual(finding["verification_method"], "analyzer")

    def test_missing_flow_is_rejected(self):
        finding = make_finding()
        del finding["flow"]
        with self.assertRaisesRegex(GateError, "flow"):
            gate_findings([finding], make_manifest(), self.repo_root, self.packs)

    def test_sink_line_outside_range_is_rejected(self):
        finding = make_finding(start_line=1, end_line=2)
        with self.assertRaisesRegex(GateError, "sink"):
            gate_findings([finding], make_manifest(), self.repo_root, self.packs)

    def test_line_without_sink_node_is_rejected(self):
        finding = make_finding(start_line=1, end_line=3)
        finding["flow"]["sink"]["line"] = 1  # `def` line: no dereference node
        with self.assertRaisesRegex(GateError, "no .*sink node"):
            gate_findings([finding], make_manifest(evidence_sink=1), self.repo_root, self.packs)

    def test_unproven_dataflow_claim_is_rejected_with_needs_review_instruction(self):
        finding = make_finding()
        with self.assertRaisesRegex(GateError, "needs_review"):
            gate_findings([finding], make_manifest(evidence_sink=99), self.repo_root, self.packs)

    def test_source_mismatch_is_rejected(self):
        finding = make_finding()
        finding["flow"]["source"]["line"] = 1
        with self.assertRaisesRegex(GateError, "needs_review"):
            gate_findings([finding], make_manifest(), self.repo_root, self.packs)

    def test_sink_kind_outside_the_pack_is_rejected(self):
        finding = make_finding()
        finding["flow"]["sink"]["kind"] = "telepathy"
        with self.assertRaisesRegex(GateError, "sink kind"):
            gate_findings([finding], make_manifest(), self.repo_root, self.packs)

    def test_control_without_pack_is_untouched(self):
        finding = make_finding(bases=[{"control_id": "sql-injection"}])
        del finding["flow"]
        gate_findings([finding], make_manifest(), self.repo_root, self.packs)
        self.assertEqual(finding["verification_method"], "manual")


class StatementSinkKindTest(unittest.TestCase):
    def test_return_sink_kind_accepts_a_handler_return(self):
        source = (
            "def acquire_slot(client, name):\n"
            "    try:\n"
            "        return client.acquire(name)\n"
            "    except Exception:\n"
            "        return True\n"
        )
        self.assertTrue(_sink_node_exists(source, 5, {"return"}))

    def test_pass_sink_kind_accepts_a_swallowed_handler(self):
        source = (
            "def refresh(store):\n"
            "    try:\n"
            "        store.reload()\n"
            "    except Exception:\n"
            "        pass\n"
        )
        self.assertTrue(_sink_node_exists(source, 5, {"pass"}))

    def test_handler_sink_kind_accepts_the_except_line(self):
        source = (
            "def refresh(store):\n"
            "    try:\n"
            "        store.reload()\n"
            "    except Exception as exc:\n"
            "        log(exc)\n"
        )
        self.assertTrue(_sink_node_exists(source, 4, {"handler"}))

    def test_return_sink_kind_rejects_the_try_line(self):
        source = (
            "def acquire_slot(client, name):\n"
            "    try:\n"
            "        return client.acquire(name)\n"
            "    except Exception:\n"
            "        return True\n"
        )
        self.assertFalse(_sink_node_exists(source, 2, {"return"}))


if __name__ == "__main__":
    unittest.main()
