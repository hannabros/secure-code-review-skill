import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "secure-code-review" / "scripts"))

import rule_packs  # noqa: E402
from analyzer.walk import analyze_source  # noqa: E402

PACKS = rule_packs.load_packs()


def evidence_for(source: str):
    result = analyze_source(source, "synthetic.py", PACKS)
    assert result.parse_error is None
    return result.evidence


class DiagnosisRegressionTest(unittest.TestCase):
    """The seven measured cases from the design spec: 6 safe, 1 vulnerable."""

    def test_short_circuit_and_isinstance_is_safe(self):
        self.assertEqual(evidence_for(
            "def short_circuit_safe(payload):\n"
            "    blob_name = payload.get('blob')\n"
            "    if blob_name and isinstance(blob_name, str):\n"
            "        return blob_name.strip()\n"
            "    return ''\n"
        ), [])

    def test_truthiness_early_return_is_safe(self):
        self.assertEqual(evidence_for(
            "def truthiness_guard(payload):\n"
            "    item = payload.get('item')\n"
            "    if not item:\n"
            "        return None\n"
            "    return item.name\n"
        ), [])

    def test_environ_get_with_default_is_safe(self):
        self.assertEqual(evidence_for(
            "import os\n"
            "def env_with_default():\n"
            "    mode = os.environ.get('MODE', 'safe')\n"
            "    return mode.upper()\n"
        ), [])

    def test_dict_get_with_default_is_safe(self):
        self.assertEqual(evidence_for(
            "def dict_get_with_default(config):\n"
            "    timeout = config.get('timeout', 30)\n"
            "    return timeout.real\n"
        ), [])

    def test_no_state_leak_across_functions(self):
        self.assertEqual(evidence_for(
            "def resolver(payload):\n"
            "    blob_name = payload.get('blob')\n"
            "    if blob_name is None:\n"
            "        raise KeyError('blob')\n"
            "    return blob_name.upper()\n"
            "def unrelated(record):\n"
            "    blob_name = record['blob']\n"
            "    return blob_name.strip()\n"
        ), [])

    def test_guarded_then_reused_is_safe(self):
        self.assertEqual(evidence_for(
            "def guarded(repo, user_id):\n"
            "    user = repo.one_or_none(user_id)\n"
            "    if user is None:\n"
            "        raise LookupError('missing')\n"
            "    return user.email\n"
        ), [])

    def test_unguarded_query_deref_is_found(self):
        evidence = evidence_for(
            "def actually_unsafe(repo):\n"
            "    person = repo.first()\n"
            "    return person.email\n"
        )
        self.assertEqual(len(evidence), 1)
        item = evidence[0]
        self.assertEqual(item.rule_id, "null-pointer-dereference")
        self.assertEqual(item.source_line, 2)
        self.assertEqual(item.sink_line, 3)
        self.assertEqual(item.sink_kind, "attribute")
        self.assertEqual(item.function, "actually_unsafe")


class RealWorldRegressionTest(unittest.TestCase):
    """Shapes taken from psf/requests, sqlmap and vulpy during a live evaluation.

    Rewritten as synthetic minimal code; no upstream identifiers or comments.
    """

    def test_ifexp_is_not_none_fallback_is_safe(self):
        # requests/src/requests/models.py: hooks = {} if hooks is None else hooks
        self.assertEqual(evidence_for(
            "def f(options: dict | None):\n"
            "    options = {} if options is None else options\n"
            "    for key in options.keys():\n"
            "        pass\n"
        ), [])

    def test_ifexp_reversed_is_not_none_fallback_is_safe(self):
        # requests/src/requests/utils.py: proxies = proxies if proxies is not None else {}
        self.assertEqual(evidence_for(
            "def f(table: dict | None):\n"
            "    table = table if table is not None else {}\n"
            "    return table.get('k', '')\n"
        ), [])

    def test_ifexp_isinstance_narrowing_is_safe(self):
        # sqlmap/lib/parse/openapi.py: url = url if isinstance(url, str) else ""
        self.assertEqual(evidence_for(
            "def f(spec):\n"
            "    url = spec.get('url')\n"
            "    url = url if isinstance(url, str) else ''\n"
            "    return url.rstrip('/')\n"
        ), [])

    def test_ifexp_truthiness_fallback_is_safe(self):
        self.assertEqual(evidence_for(
            "def f(spec):\n"
            "    name = spec.get('name')\n"
            "    name = name if name else 'default'\n"
            "    return name.upper()\n"
        ), [])

    def test_ifexp_without_a_guard_is_still_reported(self):
        evidence = evidence_for(
            "def f(spec, flag):\n"
            "    value = spec.get('v') if flag else spec.get('w')\n"
            "    return value.upper()\n"
        )
        self.assertEqual(len(evidence), 1)

    def test_imported_module_get_is_not_a_mapping_lookup(self):
        # requests.get(url) returns a response object, never None.
        self.assertEqual(evidence_for(
            "import requests\n"
            "def f(url):\n"
            "    response = requests.get(url)\n"
            "    return response.status_code\n"
        ), [])

    def test_object_built_from_imported_module_is_not_a_mapping(self):
        # s = requests.session(); s.get(url)
        self.assertEqual(evidence_for(
            "import requests\n"
            "def f(url):\n"
            "    client = requests.session()\n"
            "    reply = client.get(url)\n"
            "    return reply.text\n"
        ), [])

    def test_from_import_binding_is_also_excluded(self):
        self.assertEqual(evidence_for(
            "from mylib import httpclient\n"
            "def f(url):\n"
            "    reply = httpclient.get(url)\n"
            "    return reply.text\n"
        ), [])

    def test_aliased_import_is_excluded(self):
        self.assertEqual(evidence_for(
            "import requests as rq\n"
            "def f(url):\n"
            "    reply = rq.get(url)\n"
            "    return reply.text\n"
        ), [])

    def test_instance_of_locally_defined_class_is_not_a_mapping(self):
        # requests/tests/test_requests.py: session = CustomRedirectSession()
        self.assertEqual(evidence_for(
            "class LocalClient:\n"
            "    def get(self, url):\n"
            "        return url\n"
            "def f(url):\n"
            "    client = LocalClient()\n"
            "    reply = client.get(url)\n"
            "    return reply.text\n"
        ), [])

    def test_instance_of_class_defined_inside_a_function_is_not_a_mapping(self):
        self.assertEqual(evidence_for(
            "def f(url):\n"
            "    class Inner:\n"
            "        def get(self, target):\n"
            "            return target\n"
            "    client = Inner()\n"
            "    reply = client.get(url)\n"
            "    return reply.text\n"
        ), [])

    def test_plain_mapping_get_is_still_a_source(self):
        """The module-receiver exclusion must not disable real mapping lookups."""
        evidence = evidence_for(
            "import requests\n"
            "def f(config):\n"
            "    timeout = config.get('timeout')\n"
            "    return timeout.real\n"
        )
        self.assertEqual(len(evidence), 1)

    def test_regex_module_source_survives_the_module_exclusion(self):
        """re.search IS optional even though `re` is an imported module."""
        evidence = evidence_for(
            "import re\n"
            "def f(text):\n"
            "    found = re.search('x', text)\n"
            "    return found.group(0)\n"
        )
        self.assertEqual(len(evidence), 1)

    def test_environ_get_without_default_survives_the_exclusion(self):
        evidence = evidence_for(
            "import os\n"
            "def f():\n"
            "    mode = os.environ.get('MODE')\n"
            "    return mode.upper()\n"
        )
        self.assertEqual(len(evidence), 1)


class SourceCoverageTest(unittest.TestCase):
    def test_get_with_none_default_still_optional(self):
        evidence = evidence_for(
            "def f(d):\n"
            "    v = d.get('k', None)\n"
            "    return v.strip()\n"
        )
        self.assertEqual(len(evidence), 1)

    def test_regex_module_call(self):
        evidence = evidence_for(
            "import re\n"
            "def f(text):\n"
            "    m = re.search('x', text)\n"
            "    return m.group(0)\n"
        )
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0].sink_kind, "method")

    def test_optional_parameter_annotation(self):
        evidence = evidence_for(
            "def f(name: str | None):\n"
            "    return name.strip()\n"
        )
        self.assertEqual(len(evidence), 1)

    def test_same_file_optional_return(self):
        evidence = evidence_for(
            "def fetch(flag):\n"
            "    if flag:\n"
            "        return None\n"
            "    return 'v'\n"
            "def f(flag):\n"
            "    v = fetch(flag)\n"
            "    return v.strip()\n"
        )
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0].function, "f")

    def test_definite_none_has_high_confidence(self):
        evidence = evidence_for(
            "def f():\n"
            "    v = None\n"
            "    return v.strip()\n"
        )
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0].confidence, "high")

    def test_none_safe_callee_is_not_a_sink(self):
        self.assertEqual(evidence_for(
            "def f(d):\n"
            "    v = d.get('k')\n"
            "    if isinstance(v, str) and len(v) > 0:\n"
            "        return bool(v)\n"
            "    return repr(v)\n"
        ), [])

    def test_or_fallback_is_safe(self):
        self.assertEqual(evidence_for(
            "def f(d):\n"
            "    v = d.get('k') or 'default'\n"
            "    return v.upper()\n"
        ), [])

    def test_guards_recorded_in_evidence(self):
        evidence = evidence_for(
            "def f(d, flag):\n"
            "    v = d.get('k')\n"
            "    if flag and v is not None:\n"
            "        return v.upper()\n"
            "    return v.lower()\n"
        )
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0].sink_line, 5)

    def test_module_scope_is_analyzed(self):
        evidence = evidence_for(
            "import re\n"
            "m = re.match('a', 'b')\n"
            "value = m.group(0)\n"
        )
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0].function, "<module>")

    def test_functions_listing_includes_spans(self):
        result = analyze_source(
            "def a():\n    return 1\n\nclass C:\n    def m(self):\n        return 2\n",
            "synthetic.py",
            PACKS,
        )
        names = {item["qualname"] for item in result.functions}
        self.assertEqual(names, {"<module>", "a", "C.m"})


class DerivedFlagGuardTest(unittest.TestCase):
    """A flag assigned from a null test guards the tested variable."""

    def test_bool_flag_guards_the_optional_parameter(self):
        self.assertEqual(
            evidence_for(
                "from typing import Optional\n"
                "def load(rows: Optional[list] = None):\n"
                "    has_rows = bool(rows)\n"
                "    if has_rows:\n"
                "        for row in rows:\n"
                "            print(row)\n"
            ),
            [],
        )

    def test_is_not_none_flag_early_return_is_safe(self):
        self.assertEqual(
            evidence_for(
                "def f(d):\n"
                "    row = d.get('k')\n"
                "    found = row is not None\n"
                "    if not found:\n"
                "        return ''\n"
                "    return row.name\n"
            ),
            [],
        )

    def test_flag_on_the_none_branch_still_reports(self):
        evidence = evidence_for(
            "def f(d):\n"
            "    row = d.get('k')\n"
            "    found = row is not None\n"
            "    if not found:\n"
            "        return row.name\n"
            "    return ''\n"
        )
        self.assertEqual([item.sink_line for item in evidence], [5])

    def test_flag_is_stale_after_the_variable_is_reassigned(self):
        evidence = evidence_for(
            "def f(d):\n"
            "    row = d.get('k')\n"
            "    found = bool(row)\n"
            "    row = d.get('other')\n"
            "    if found:\n"
            "        return row.name\n"
            "    return ''\n"
        )
        self.assertEqual([item.sink_line for item in evidence], [6])


class RegexReceiverTest(unittest.TestCase):
    """.match/.search/.fullmatch are Match-or-None only on a compiled pattern."""

    def test_search_on_an_unknown_client_is_not_a_regex_source(self):
        self.assertEqual(
            evidence_for(
                "def outer(search_client):\n"
                "    def run():\n"
                "        results = search_client.search(search_text='q')\n"
                "        for hit in results:\n"
                "            print(hit)\n"
                "    return run\n"
            ),
            [],
        )

    def test_module_level_compiled_pattern_is_a_source(self):
        evidence = evidence_for(
            "import re\n"
            "DIGITS = re.compile('[0-9]+')\n"
            "def f(text):\n"
            "    found = DIGITS.search(text)\n"
            "    return found.group(0)\n"
        )
        self.assertEqual([item.sink_line for item in evidence], [5])

    def test_local_compiled_pattern_is_a_source(self):
        evidence = evidence_for(
            "import re\n"
            "def f(text):\n"
            "    digits = re.compile('[0-9]+')\n"
            "    found = digits.match(text)\n"
            "    return found.group(0)\n"
        )
        self.assertEqual([item.sink_line for item in evidence], [5])


if __name__ == "__main__":
    unittest.main()
