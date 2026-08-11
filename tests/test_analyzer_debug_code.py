import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "secure-code-review" / "scripts"))

import rule_packs  # noqa: E402
from analyzer.walk import analyze_source  # noqa: E402

PACKS = rule_packs.load_packs()
RULE = "debug-code-left-in-production"


def evidence_for(source: str):
    result = analyze_source(source, "sample.py", PACKS)
    assert result.parse_error is None, result.parse_error
    return [item for item in result.evidence if item.rule_id == RULE]


class DebugCodeTest(unittest.TestCase):
    def test_secret_keyword_argument_is_confirmed(self):
        source = (
            "def call(params):\n"
            "    logger.debug('Parameters: %s', params['api_key'])\n"
        )
        items = evidence_for(source)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].verdict_hint, "confirmed")
        self.assertEqual(items[0].sink_kind, "call")
        self.assertEqual(items[0].sink_line, 2)

    def test_secret_variable_name_is_confirmed(self):
        source = (
            "def call(access_token):\n"
            "    logger.debug(f'token={access_token}')\n"
        )
        self.assertEqual(len(evidence_for(source)), 1)

    def test_header_argument_is_confirmed(self):
        source = (
            "def call(headers):\n"
            "    logging.debug('Headers: %s', headers)\n"
        )
        self.assertEqual(len(evidence_for(source)), 1)

    def test_plain_debug_call_emits_nothing(self):
        source = (
            "def loop(rows):\n"
            "    for index, row in enumerate(rows):\n"
            "        logger.debug('row %s', index)\n"
        )
        self.assertEqual(evidence_for(source), [])

    def test_plain_print_emits_nothing(self):
        source = "def show(count):\n    print(count)\n"
        self.assertEqual(evidence_for(source), [])

    def test_breakpoint_is_confirmed(self):
        source = "def f():\n    breakpoint()\n    return 1\n"
        items = evidence_for(source)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].severity, "high")

    def test_pdb_set_trace_is_confirmed(self):
        source = "import pdb\ndef f():\n    pdb.set_trace()\n    return 1\n"
        self.assertEqual(len(evidence_for(source)), 1)

    def test_secret_in_comment_is_ignored(self):
        source = "def f():\n    # api_key handling\n    logger.debug('start')\n"
        self.assertEqual(evidence_for(source), [])

    def test_non_debug_logging_of_secret_is_ignored(self):
        source = "def f(api_key):\n    logger.info('ok')\n    return api_key\n"
        self.assertEqual(evidence_for(source), [])


if __name__ == "__main__":
    unittest.main()
