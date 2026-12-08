"""Syntactic layer: guide-shape hits that carry no semantic proof are advisory evidence."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "secure-code-review" / "scripts"))

import rule_packs  # noqa: E402
from analyzer.walk import analyze_source  # noqa: E402

PACKS = rule_packs.load_packs()


def run(source: str):
    result = analyze_source(source, "snippet.py", PACKS)
    assert result.parse_error is None, result.parse_error
    return result


def keys(items):
    return [(e.rule_id, e.source_line, e.sink_line, e.sink_kind, e.verdict_hint, e.method) for e in items]


class ExceptionSyntacticTest(unittest.TestCase):
    def test_broad_fail_closed_handler_is_syntactic_false_positive(self):
        result = run(
            "def load(path):\n"
            "    try:\n"
            "        return parse(path)\n"
            "    except Exception as exc:\n"
            "        raise RuntimeError(path) from exc\n"
        )
        self.assertEqual(keys(result.evidence), [])
        self.assertEqual(
            keys(result.syntactic),
            [("improper-exception-handling", 4, 4, "handler", "false_positive", "python-syntactic")],
        )
        self.assertIn("fail-closed", result.syntactic[0].unguarded_path)

    def test_broad_handler_with_guarded_none_return_is_syntactic_advisory(self):
        result = run(
            "def make():\n"
            "    try:\n"
            "        return object()\n"
            "    except Exception:\n"
            "        return None\n"
            "\n"
            "def use():\n"
            "    p = make()\n"
            "    if p is None:\n"
            "        return\n"
            "    p.x\n"
        )
        self.assertEqual(keys(result.evidence), [])
        self.assertEqual([e.verdict_hint for e in result.syntactic], ["advisory"])

    def test_narrow_fail_closed_handler_emits_nothing(self):
        result = run(
            "def load(path):\n"
            "    try:\n"
            "        return parse(path)\n"
            "    except OSError as exc:\n"
            "        raise RuntimeError(path) from exc\n"
        )
        self.assertEqual(keys(result.evidence), [])
        self.assertEqual(keys(result.syntactic), [])

    def test_semantic_evidence_is_not_duplicated_as_syntactic(self):
        result = run(
            "def load(path):\n"
            "    try:\n"
            "        return parse(path)\n"
            "    except Exception:\n"
            "        return ''\n"
        )
        self.assertEqual([e.rule_id for e in result.evidence], ["improper-exception-handling"])
        self.assertEqual(keys(result.syntactic), [])

    def test_bare_swallow_gets_exception_rule_syntactic_hit(self):
        # Semantic layer files a swallow under missing-error-response only; the
        # guide-shape hit for 부적절한 예외 처리 still needs a row.
        result = run(
            "def refresh(store):\n"
            "    try:\n"
            "        store.reload()\n"
            "    except:\n"
            "        pass\n"
        )
        self.assertEqual([e.rule_id for e in result.evidence], ["missing-error-response"])
        self.assertEqual([e.rule_id for e in result.syntactic], ["improper-exception-handling"])


class VocabularyStrengthTest(unittest.TestCase):
    def test_weak_vocabulary_alone_does_not_promote(self):
        result = run(
            "def _count_tokens(text):\n"
            "    try:\n"
            "        return len(encode(text))\n"
            "    except Exception:\n"
            "        return len(text) // 4\n"
        )
        self.assertEqual([e.verdict_hint for e in result.evidence], ["advisory"])

    def test_strong_vocabulary_promotes(self):
        result = run(
            "def _load_mask_patterns(path):\n"
            "    try:\n"
            "        return json.loads(path)\n"
            "    except Exception:\n"
            "        return {}\n"
        )
        self.assertEqual([e.verdict_hint for e in result.evidence], ["confirmed"])


class DebugSyntacticTest(unittest.TestCase):
    def test_plain_debug_call_is_syntactic_advisory(self):
        result = run("def f(n):\n    logger.debug('count=%s', n)\n")
        self.assertEqual(keys(result.evidence), [])
        self.assertEqual(
            keys(result.syntactic),
            [("debug-code-left-in-production", 2, 2, "call", "advisory", "python-syntactic")],
        )

    def test_debug_wrapper_method_is_syntactic_advisory(self):
        result = run("def f(self, run):\n    self._log_debug_event('on_tool_end', run)\n")
        self.assertEqual([e.verdict_hint for e in result.syntactic], ["advisory"])

    def test_info_call_emits_nothing(self):
        result = run("def f(n):\n    logger.info('count=%s', n)\n")
        self.assertEqual(keys(result.syntactic), [])

    def test_header_lookup_by_plain_key_is_not_a_secret(self):
        result = run("def f(response):\n    logger.debug(response.headers.get('Content-Type'))\n")
        self.assertEqual(keys(result.evidence), [])
        self.assertEqual(len(result.syntactic), 1)

    def test_whole_headers_object_is_a_secret(self):
        result = run("def f(headers):\n    logger.debug(f'Headers: {headers}')\n")
        self.assertEqual([e.verdict_hint for e in result.evidence], ["confirmed"])


class ScanWiringTest(unittest.TestCase):
    def test_syntactic_hits_become_python_syntactic_candidates(self):
        import tempfile
        import security_scan

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "m.py"
            path.write_text("def f(n):\n    print(n)\n", encoding="utf-8")
            report = security_scan.scan_paths([path])
        kinds = {item["kind"]: item for item in report["candidates"]}
        self.assertIn("python-syntactic", kinds)
        self.assertEqual(kinds["python-syntactic"]["verdict_hint"], "advisory")
        self.assertEqual(kinds["python-syntactic"]["control_id"], "debug-code-left-in-production")


if __name__ == "__main__":
    unittest.main()
