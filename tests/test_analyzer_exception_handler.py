import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "secure-code-review" / "scripts"))

import rule_packs  # noqa: E402
from analyzer.walk import analyze_source  # noqa: E402

PACKS = rule_packs.load_packs()


def evidence_for(source: str, rule_id: str | None = None):
    result = analyze_source(source, "sample.py", PACKS)
    assert result.parse_error is None, result.parse_error
    items = result.evidence
    if rule_id is not None:
        items = [item for item in items if item.rule_id == rule_id]
    return items


class ExitClassificationTest(unittest.TestCase):
    def test_reraise_produces_no_evidence(self):
        source = (
            "import logging\n"
            "logger = logging.getLogger(__name__)\n"
            "def load(path):\n"
            "    try:\n"
            "        return open(path).read()\n"
            "    except OSError as exc:\n"
            "        logger.error('failed: %s', exc)\n"
            "        raise\n"
        )
        self.assertEqual(evidence_for(source), [])

    def test_fail_open_return_true_is_reported(self):
        source = (
            "def take(name):\n"
            "    try:\n"
            "        return backend.take(name)\n"
            "    except Exception:\n"
            "        return True\n"
        )
        items = evidence_for(source, "improper-exception-handling")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].sink_kind, "return")
        self.assertEqual(items[0].sink_line, 5)
        self.assertEqual(items[0].source_line, 4)

    def test_swallow_routes_to_missing_error_response(self):
        source = (
            "def refresh(store):\n"
            "    try:\n"
            "        store.reload()\n"
            "    except Exception:\n"
            "        pass\n"
        )
        rules = {item.rule_id for item in evidence_for(source)}
        self.assertEqual(rules, {"missing-error-response"})

    def test_fallthrough_handler_sink_kind_is_handler(self):
        source = (
            "def refresh(store):\n"
            "    try:\n"
            "        store.reload()\n"
            "    except Exception as exc:\n"
            "        print(exc)\n"
        )
        items = evidence_for(source, "missing-error-response")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].sink_kind, "handler")
        self.assertEqual(items[0].sink_line, 4)

    def test_default_verdict_hint_without_amplifier_is_advisory(self):
        source = (
            "def parse(raw):\n"
            "    try:\n"
            "        return int(raw)\n"
            "    except Exception:\n"
            "        return 0\n"
        )
        items = evidence_for(source, "improper-exception-handling")
        self.assertEqual([item.verdict_hint for item in items], ["advisory"])

    def test_nested_function_handlers_are_not_double_counted(self):
        source = (
            "def outer():\n"
            "    try:\n"
            "        a()\n"
            "    except Exception:\n"
            "        return {}\n"
            "    def inner():\n"
            "        try:\n"
            "            b()\n"
            "        except Exception:\n"
            "            return {}\n"
        )
        items = evidence_for(source, "improper-exception-handling")
        self.assertEqual(sorted(item.sink_line for item in items), [5, 10])

    def test_module_level_handler_is_reported_once(self):
        source = (
            "try:\n"
            "    import fast_json as json_impl\n"
            "except Exception:\n"
            "    json_impl = None\n"
            "    DEFAULTS = {}\n"
        )
        items = evidence_for(source)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].function, "<module>")


class AmplifierTest(unittest.TestCase):
    def test_security_sink_in_try_body_promotes_to_confirmed(self):
        source = (
            "def take_slot(client, name):\n"
            "    try:\n"
            "        return client.acquire(name)\n"
            "    except Exception:\n"
            "        return True\n"
        )
        items = evidence_for(source, "improper-exception-handling")
        self.assertEqual([item.verdict_hint for item in items], ["confirmed"])
        self.assertEqual([g["kind"] for g in items[0].guards], ["security-sink"])

    def test_security_vocabulary_in_function_name_promotes(self):
        source = (
            "def load_mask_patterns(path):\n"
            "    try:\n"
            "        return read_json(path)\n"
            "    except Exception:\n"
            "        return {}\n"
        )
        items = evidence_for(source, "improper-exception-handling")
        self.assertEqual(items[0].verdict_hint, "confirmed")
        self.assertIn("security-vocabulary", {g["kind"] for g in items[0].guards})

    def test_boolean_success_contract_promotes(self):
        source = (
            "def can_publish(user, doc):\n"
            "    try:\n"
            "        return backend.query(user, doc)\n"
            "    except Exception:\n"
            "        return True\n"
        )
        items = evidence_for(source, "improper-exception-handling")
        self.assertEqual(items[0].verdict_hint, "confirmed")

    def test_no_amplifier_stays_advisory(self):
        source = (
            "def parse_page_count(raw):\n"
            "    try:\n"
            "        return int(raw)\n"
            "    except Exception:\n"
            "        return 0\n"
        )
        items = evidence_for(source, "improper-exception-handling")
        self.assertEqual(items[0].verdict_hint, "advisory")

    def test_amplified_swallow_reports_under_both_rules(self):
        source = (
            "def apply_mask(payload):\n"
            "    masked = mask_secrets(payload)\n"
            "    try:\n"
            "        payload.content = masked\n"
            "    except Exception:\n"
            "        pass\n"
            "    return payload\n"
        )
        rules = sorted(item.rule_id for item in evidence_for(source))
        self.assertEqual(rules, ["improper-exception-handling", "missing-error-response"])

    def test_unamplified_swallow_reports_only_missing_error_response(self):
        source = (
            "def count_rows(table):\n"
            "    try:\n"
            "        table.refresh()\n"
            "    except Exception:\n"
            "        pass\n"
            "    return 0\n"
        )
        rules = sorted(item.rule_id for item in evidence_for(source))
        self.assertEqual(rules, ["missing-error-response"])

    def test_security_sink_fail_open_is_critical(self):
        source = (
            "def take_slot(client, name):\n"
            "    try:\n"
            "        return client.acquire(name)\n"
            "    except Exception:\n"
            "        return True\n"
        )
        self.assertEqual(evidence_for(source)[0].severity, "critical")

    def test_dangerous_sink_in_try_body_promotes_to_confirmed(self):
        """A handler that conceals the failure of a code-execution sink."""
        source = (
            "def parse_payload(result):\n"
            "    if isinstance(result, str):\n"
            "        try:\n"
            "            return eval(result)\n"
            "        except:\n"
            "            return as_text(result)\n"
            "    return result\n"
        )
        items = evidence_for(source, "improper-exception-handling")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].verdict_hint, "confirmed")
        self.assertEqual(items[0].severity, "critical")
        self.assertIn("dangerous-sink", {g["kind"] for g in items[0].guards})

    def test_deserialization_sink_also_promotes(self):
        source = (
            "def restore(blob):\n"
            "    try:\n"
            "        return pickle.loads(blob)\n"
            "    except Exception:\n"
            "        return {}\n"
        )
        items = evidence_for(source, "improper-exception-handling")
        self.assertIn("dangerous-sink", {g["kind"] for g in items[0].guards})

    def test_ordinary_call_is_not_a_dangerous_sink(self):
        source = (
            "def parse_payload(raw):\n"
            "    try:\n"
            "        return json.loads(raw)\n"
            "    except Exception:\n"
            "        return {}\n"
        )
        items = evidence_for(source, "improper-exception-handling")
        self.assertEqual(items[0].verdict_hint, "advisory")

    def test_unamplified_is_low_severity(self):
        source = (
            "def parse_page_count(raw):\n"
            "    try:\n"
            "        return int(raw)\n"
            "    except Exception:\n"
            "        return 0\n"
        )
        self.assertEqual(evidence_for(source)[0].severity, "low")


class AmbiguousResolutionTest(unittest.TestCase):
    def test_guarded_caller_makes_return_none_fail_closed(self):
        source = (
            "def decode_token(raw):\n"
            "    try:\n"
            "        return backend.decode(raw)\n"
            "    except Exception:\n"
            "        return None\n"
            "\n"
            "def handle(raw):\n"
            "    claims = decode_token(raw)\n"
            "    if claims is None:\n"
            "        raise PermissionError('invalid token')\n"
            "    return claims\n"
        )
        self.assertEqual(evidence_for(source), [])

    def test_truthiness_guard_also_counts(self):
        source = (
            "def lookup_policy(name):\n"
            "    try:\n"
            "        return store.get(name)\n"
            "    except Exception:\n"
            "        return None\n"
            "\n"
            "def apply(name):\n"
            "    policy = lookup_policy(name)\n"
            "    if not policy:\n"
            "        raise LookupError(name)\n"
            "    return policy.rules\n"
        )
        self.assertEqual(evidence_for(source), [])

    def test_unguarded_caller_makes_return_none_fail_open(self):
        source = (
            "def lookup_policy(name):\n"
            "    try:\n"
            "        return store.get(name)\n"
            "    except Exception:\n"
            "        return None\n"
            "\n"
            "def apply(name):\n"
            "    policy = lookup_policy(name)\n"
            "    return policy.rules\n"
        )
        items = evidence_for(source, "improper-exception-handling")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].verdict_hint, "confirmed")

    def test_no_same_file_caller_is_needs_review(self):
        source = (
            "def lookup_policy(name):\n"
            "    try:\n"
            "        return store.get(name)\n"
            "    except Exception:\n"
            "        return None\n"
        )
        items = evidence_for(source, "improper-exception-handling")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].verdict_hint, "needs_review")

    def test_needs_review_is_never_downgraded_to_advisory(self):
        source = (
            "def parse_count(raw):\n"
            "    try:\n"
            "        return int(raw)\n"
            "    except Exception:\n"
            "        return None\n"
        )
        items = evidence_for(source, "improper-exception-handling")
        self.assertEqual(items[0].verdict_hint, "needs_review")

    def test_direct_call_in_if_test_counts_as_guarded(self):
        source = (
            "def read_flag(name):\n"
            "    try:\n"
            "        return store.get(name)\n"
            "    except Exception:\n"
            "        return None\n"
            "\n"
            "def use(name):\n"
            "    if read_flag(name) is None:\n"
            "        raise LookupError(name)\n"
            "    return True\n"
        )
        self.assertEqual(evidence_for(source), [])


if __name__ == "__main__":
    unittest.main()
