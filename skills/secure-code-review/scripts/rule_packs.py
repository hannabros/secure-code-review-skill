#!/usr/bin/env python3
"""Load and checksum declarative Rule Packs."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = SKILL_ROOT / "rules"
INDEX_PATH = RULES_DIR / "index.json"

REQUIRED_FIELDS = (
    "schema_version", "rule_id", "proof_level", "applies_to", "sources",
    "propagation", "sinks", "guards", "false_positive_conditions",
    "required_evidence", "guide_basis", "examples", "remediation",
)
PROOF_LEVELS = {"dataflow", "local", "architectural"}


class RulePackError(ValueError):
    pass


def _validate(pack: dict, path: Path) -> None:
    for field in REQUIRED_FIELDS:
        if field not in pack:
            raise RulePackError(f"{path.name}: missing field {field!r}")
    if pack["proof_level"] not in PROOF_LEVELS:
        raise RulePackError(f"{path.name}: invalid proof_level {pack['proof_level']!r}")
    if pack["rule_id"] != path.stem:
        raise RulePackError(f"{path.name}: rule_id must match the file name")
    if not isinstance(pack["applies_to"].get("languages"), list) or not pack["applies_to"]["languages"]:
        raise RulePackError(f"{path.name}: applies_to.languages must be a non-empty array")
    evidence = pack["required_evidence"].get(pack["proof_level"])
    if not isinstance(evidence, list) or not evidence:
        raise RulePackError(f"{path.name}: required_evidence must cover its own proof_level")
    examples = pack["examples"]
    if not isinstance(examples.get("vulnerable"), str) or not isinstance(examples.get("safe"), str):
        raise RulePackError(f"{path.name}: examples.vulnerable and examples.safe are required")


def pack_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_packs(rules_dir: Path = RULES_DIR) -> dict[str, dict]:
    packs: dict[str, dict] = {}
    for path in sorted(rules_dir.glob("*.json")):
        if path.name == "index.json":
            continue
        pack = json.loads(path.read_text(encoding="utf-8"))
        _validate(pack, path)
        pack["_sha256"] = pack_sha256(path)
        packs[pack["rule_id"]] = pack
    return packs


def pack_set(packs: dict[str, dict]) -> dict:
    shas = {rule_id: pack["_sha256"] for rule_id, pack in sorted(packs.items())}
    combined = hashlib.sha256(
        json.dumps(shas, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return {"packs": shas, "pack_set_sha256": combined}


def packs_for_language(packs: dict[str, dict], language: str) -> dict[str, dict]:
    return {
        rule_id: pack
        for rule_id, pack in packs.items()
        if language in pack["applies_to"]["languages"]
    }


def update_index() -> dict:
    index = {"schema_version": 1, **pack_set(load_packs())}
    INDEX_PATH.write_text(
        json.dumps(index, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return index


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--update-index", action="store_true")
    args = parser.parse_args()
    if args.update_index:
        print(json.dumps(update_index(), ensure_ascii=False, indent=2))
        return 0
    print(json.dumps(pack_set(load_packs()), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
