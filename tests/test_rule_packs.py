import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "secure-code-review" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import rule_packs  # noqa: E402


class RulePackTest(unittest.TestCase):
    def test_loads_null_pack_with_required_fields(self):
        packs = rule_packs.load_packs()
        self.assertIn("null-pointer-dereference", packs)
        pack = packs["null-pointer-dereference"]
        for field in rule_packs.REQUIRED_FIELDS:
            self.assertIn(field, pack, field)
        self.assertEqual(pack["proof_level"], "dataflow")
        self.assertIn("python", pack["applies_to"]["languages"])
        self.assertIn("source", pack["required_evidence"]["dataflow"])
        self.assertTrue(pack["examples"]["vulnerable"].strip())
        self.assertTrue(pack["examples"]["safe"].strip())

    def test_rule_ids_reference_known_controls(self):
        routing = json.loads(
            (SCRIPTS.parent / "references" / "control-routing.json").read_text(encoding="utf-8")
        )
        control_ids = {item["id"] for item in routing["controls"]}
        for rule_id in rule_packs.load_packs():
            self.assertIn(rule_id, control_ids)

    def test_index_checksums_match_pack_files(self):
        packs = rule_packs.load_packs()
        index = json.loads(
            (SCRIPTS.parent / "rules" / "index.json").read_text(encoding="utf-8")
        )
        current = rule_packs.pack_set(packs)
        self.assertEqual(index["packs"], current["packs"])
        self.assertEqual(index["pack_set_sha256"], current["pack_set_sha256"])

    def test_guide_basis_uses_known_guides(self):
        for pack in rule_packs.load_packs().values():
            for basis in pack["guide_basis"]:
                self.assertIn(
                    basis["guide_id"],
                    {"software-security-guide-2021", "python-secure-coding-guide-2022"},
                )


if __name__ == "__main__":
    unittest.main()
