#!/usr/bin/env python3
"""Compare analyzer output with expected.json per rule fixture directory."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "secure-code-review" / "scripts"))

import rule_packs  # noqa: E402
from analyzer.walk import analyze_file  # noqa: E402

RULES_TEST_ROOT = ROOT / "tests" / "rules"


def _key(item: dict) -> tuple:
    return (
        item["rule_id"],
        item["source_line"],
        item["sink_line"],
        item["kind"],
        item.get("verdict_hint", "confirmed"),
    )


def evaluate(rules_dir: Path) -> dict:
    packs = rule_packs.load_packs()
    expected_map = json.loads((rules_dir / "expected.json").read_text(encoding="utf-8"))
    fixtures = {}
    totals = {"expected": 0, "actual": 0, "false_positives": 0, "false_negatives": 0}
    for name in sorted(expected_map):
        path = rules_dir / name
        result = analyze_file(path, packs)
        if result.parse_error:
            raise ValueError(f"{name}: parse failed: {result.parse_error}")
        actual = [
            {
                "rule_id": item.rule_id,
                "source_line": item.source_line,
                "sink_line": item.sink_line,
                "kind": item.sink_kind,
                "verdict_hint": item.verdict_hint,
            }
            for item in result.evidence
        ]
        expected = expected_map[name]
        expected_keys = {_key(item) for item in expected}
        actual_keys = {_key(item) for item in actual}
        false_positives = sorted(actual_keys - expected_keys)
        false_negatives = sorted(expected_keys - actual_keys)
        fixtures[name] = {
            "expected": expected,
            "actual": actual,
            "false_positives": false_positives,
            "false_negatives": false_negatives,
        }
        totals["expected"] += len(expected)
        totals["actual"] += len(actual)
        totals["false_positives"] += len(false_positives)
        totals["false_negatives"] += len(false_negatives)
    matched = totals["expected"] - totals["false_negatives"]
    totals["precision"] = round(matched / totals["actual"], 4) if totals["actual"] else 1.0
    totals["recall"] = round(matched / totals["expected"], 4) if totals["expected"] else 1.0
    return {"fixtures": fixtures, "totals": totals}


def main() -> int:
    exit_code = 0
    for rules_dir in sorted(RULES_TEST_ROOT.iterdir()):
        if not (rules_dir / "expected.json").exists():
            continue
        report = evaluate(rules_dir)
        print(f"== {rules_dir.name} ==")
        for name, row in report["fixtures"].items():
            status = "OK"
            if row["false_positives"] or row["false_negatives"]:
                status = f"FP={len(row['false_positives'])} FN={len(row['false_negatives'])}"
                exit_code = 1
            print(f"  {name:28} expected={len(row['expected']):2} actual={len(row['actual']):2} {status}")
            for item in row["false_positives"]:
                print(f"    FP: {item}")
            for item in row["false_negatives"]:
                print(f"    FN: {item}")
        totals = report["totals"]
        print(
            f"  totals: expected={totals['expected']} actual={totals['actual']} "
            f"FP={totals['false_positives']} FN={totals['false_negatives']}"
        )
        print(f"  precision={totals['precision']} recall={totals['recall']}")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
