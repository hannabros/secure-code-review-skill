"""Rule packs for weak crypto, insecure randomness, hardcoded secrets, resource release, path traversal."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "secure-code-review" / "scripts"))

import rule_packs  # noqa: E402
from analyzer.walk import analyze_source  # noqa: E402

PACKS = rule_packs.load_packs()
NEW = ("weak-cryptography", "insecure-randomness", "hardcoded-sensitive-information",
       "improper-resource-release", "path-traversal-resource-injection")


def run(source):
    result = analyze_source(source, "snippet.py", PACKS)
    assert result.parse_error is None, result.parse_error
    return result


def semantic(result, rule):
    return [(e.sink_line, e.sink_kind, e.verdict_hint) for e in result.evidence if e.rule_id == rule]


def syntactic(result, rule):
    return [(e.sink_line, e.verdict_hint) for e in result.syntactic if e.rule_id == rule]


class PackExamplesTest(unittest.TestCase):
    def test_packs_exist(self):
        for rule in NEW:
            self.assertIn(rule, PACKS)

    def test_vulnerable_example_detected_and_safe_example_silent(self):
        for rule in NEW:
            with self.subTest(rule=rule):
                bad = run(PACKS[rule]["examples"]["vulnerable"])
                good = run(PACKS[rule]["examples"]["safe"])
                self.assertTrue(semantic(bad, rule), rule)
                self.assertEqual(semantic(good, rule), [], rule)


class WeakCryptoTest(unittest.TestCase):
    R = "weak-cryptography"

    def test_md5_on_password_is_confirmed(self):
        r = run("import hashlib\ndef hash_password(password):\n    return hashlib.md5(password.encode()).hexdigest()\n")
        self.assertEqual(semantic(r, self.R), [(3, "call", "confirmed")])

    def test_md5_identifier_is_syntactic_advisory(self):
        r = run("import hashlib\ndef file_id(name):\n    return hashlib.md5(name.encode()).hexdigest()\n")
        self.assertEqual(semantic(r, self.R), [])
        self.assertEqual(syntactic(r, self.R), [(3, "advisory")])

    def test_usedforsecurity_false_is_false_positive(self):
        r = run("import hashlib\ndef digest(data):\n    return hashlib.md5(data, usedforsecurity=False).hexdigest()\n")
        self.assertEqual(semantic(r, self.R), [])
        self.assertEqual(syntactic(r, self.R), [(3, "false_positive")])

    def test_sha256_is_silent(self):
        r = run("import hashlib\ndef h(password):\n    return hashlib.sha256(password.encode()).hexdigest()\n")
        self.assertEqual(semantic(r, self.R) + syntactic(r, self.R), [])


class InsecureRandomTest(unittest.TestCase):
    R = "insecure-randomness"

    def test_random_for_token_is_confirmed(self):
        r = run("import random\ndef issue():\n    token = random.randint(0, 999999)\n    return token\n")
        self.assertEqual(semantic(r, self.R), [(3, "call", "confirmed")])

    def test_random_in_otp_function_is_confirmed(self):
        r = run("import random\ndef make_otp():\n    return random.choice('0123456789')\n")
        self.assertEqual(semantic(r, self.R), [(3, "call", "confirmed")])

    def test_random_jitter_is_syntactic_advisory(self):
        r = run("import random\ndef backoff():\n    jitter = random.uniform(0, 1)\n    return jitter\n")
        self.assertEqual(semantic(r, self.R), [])
        self.assertEqual(syntactic(r, self.R), [(3, "advisory")])

    def test_secrets_module_is_silent(self):
        r = run("import secrets\ndef issue():\n    token = secrets.token_hex(16)\n    return token\n")
        self.assertEqual(semantic(r, self.R) + syntactic(r, self.R), [])


class HardcodedSecretTest(unittest.TestCase):
    R = "hardcoded-sensitive-information"

    def test_literal_api_key_is_confirmed(self):
        r = run('API_KEY = "sk-live-abcdef123456"\n')
        self.assertEqual(semantic(r, self.R), [(1, "literal", "confirmed")])

    def test_keyword_and_dict_literals_are_confirmed(self):
        r = run('def build():\n    c = Client(api_key="abcdefgh12345678")\n    return {"password": "hunter2hunter2"}\n')
        self.assertEqual(semantic(r, self.R), [(2, "literal", "confirmed"), (3, "literal", "confirmed")])

    def test_empty_and_placeholder_values_are_false_positive(self):
        r = run('password = ""\ntoken = "<your-token>"\n')
        self.assertEqual(semantic(r, self.R), [])
        self.assertEqual(syntactic(r, self.R), [(1, "false_positive"), (2, "false_positive")])

    def test_env_lookup_and_unrelated_names_are_silent(self):
        r = run('import os\npassword = os.getenv("PASSWORD")\ntokenizer_name = "bert-base-uncased"\naccount_host = "acc.blob.core.windows.net"\n')
        self.assertEqual(semantic(r, self.R) + syntactic(r, self.R), [])


class ResourceReleaseTest(unittest.TestCase):
    R = "improper-resource-release"

    def test_open_without_close_is_confirmed(self):
        r = run("def read(p):\n    f = open(p)\n    return f.read()\n")
        self.assertEqual(semantic(r, self.R), [(2, "call", "confirmed")])

    def test_close_outside_finally_is_advisory(self):
        r = run("def read(p):\n    f = open(p)\n    data = f.read()\n    f.close()\n    return data\n")
        self.assertEqual(semantic(r, self.R), [(2, "call", "advisory")])

    def test_close_in_finally_is_false_positive(self):
        r = run("def read(p):\n    f = open(p)\n    try:\n        return f.read()\n    finally:\n        f.close()\n")
        self.assertEqual(semantic(r, self.R), [])
        self.assertEqual(syntactic(r, self.R), [(2, "false_positive")])

    def test_with_statement_is_silent(self):
        r = run("def read(p):\n    with open(p) as f:\n        return f.read()\n")
        self.assertEqual(semantic(r, self.R) + syntactic(r, self.R), [])


class PathTraversalTest(unittest.TestCase):
    R = "path-traversal-resource-injection"

    def test_route_parameter_reaching_open_needs_review(self):
        r = run("import os\nBASE = '/data'\n@router.get('/f')\ndef load(name):\n    return open(os.path.join(BASE, name)).read()\n")
        self.assertEqual(semantic(r, self.R), [(5, "call", "needs_review")])

    def test_request_value_through_assignment_needs_review(self):
        r = run("import os\nBASE = '/data'\ndef load(request):\n    p = os.path.join(BASE, request.args['n'])\n    return open(p).read()\n")
        self.assertEqual(semantic(r, self.R), [(5, "call", "needs_review")])

    def test_plain_helper_parameter_is_syntactic_advisory(self):
        r = run("import os\nBASE = '/data'\ndef load(name):\n    return open(os.path.join(BASE, name)).read()\n")
        self.assertEqual(semantic(r, self.R), [])
        self.assertEqual(syntactic(r, self.R), [(4, "advisory")])

    def test_safe_helper_wrapper_is_false_positive(self):
        r = run("def load(name):\n    return open(_safe_path(BASE, name)).read()\n")
        self.assertEqual(semantic(r, self.R), [])
        self.assertEqual(syntactic(r, self.R), [(2, "false_positive")])

    def test_prefix_check_is_false_positive(self):
        r = run(
            "import os\nBASE = '/data'\ndef load(name):\n    p = os.path.realpath(os.path.join(BASE, name))\n"
            "    if not p.startswith(BASE):\n        raise ValueError(name)\n    return open(p).read()\n"
        )
        self.assertEqual(semantic(r, self.R), [])
        self.assertEqual(syntactic(r, self.R), [(7, "false_positive")])

    HELPER = (
        "import os\nBASE = '/d'\n"
        "def _store(project_id, name):\n    d = os.path.join(BASE, project_id)\n    os.makedirs(d)\n    return d\n\n"
    )

    def test_route_param_through_same_file_helper_needs_review(self):
        r = run(self.HELPER + "@router.post('/f')\nasync def upload(project_id: str, name: str):\n    return _store(project_id, name)\n")
        self.assertEqual(semantic(r, self.R), [(5, "call", "needs_review")])
        item = next(e for e in r.evidence if e.rule_id == self.R)
        self.assertEqual(item.source_line, 10)
        self.assertIn("_store", item.unguarded_path)

    def test_helper_called_with_constant_stays_advisory(self):
        r = run(self.HELPER + "@router.post('/f')\nasync def upload(name: str):\n    return _store('fixed', name)\n")
        self.assertEqual(semantic(r, self.R), [])
        self.assertEqual(syntactic(r, self.R), [(5, "advisory")])

    def test_constant_path_is_silent(self):
        r = run("def load():\n    return open('/etc/app.conf').read()\n")
        self.assertEqual(semantic(r, self.R) + syntactic(r, self.R), [])


if __name__ == "__main__":
    unittest.main()
