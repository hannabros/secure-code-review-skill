#!/usr/bin/env python3
"""Build an exhaustive, language-aware control ledger for secure-code-review."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from review_scope import git_root, language_inventory


SKILL_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ROUTING = SKILL_ROOT / "references" / "control-routing.json"


def build_plan(paths, routing_path: Path = DEFAULT_ROUTING) -> dict:
    routing = json.loads(routing_path.read_text(encoding="utf-8"))
    inventory = language_inventory(paths)
    detected = sorted(language for language, files in inventory.items() if files and language != "other")
    detected_set = set(detected)

    guides = []
    for guide in routing["guides"]:
        languages = guide["languages"]
        enabled = "*" in languages or bool(detected_set.intersection(languages))
        guides.append(
            {
                "id": guide["id"],
                "name": guide["name"],
                "applicability": guide["default_applicability"],
                "enabled": enabled,
                "matched_languages": detected if "*" in languages else sorted(detected_set.intersection(languages)),
                "references": guide["references"] if enabled else [],
            }
        )

    guide_by_id = {guide["id"]: guide for guide in routing["guides"]}
    software_guide = guide_by_id["software-security-guide-2021"]
    python_guide = guide_by_id["python-secure-coding-guide-2022"]
    coverage = []
    conditional_controls = []
    for control in routing["controls"]:
        if control["applicability"] == "common":
            software_languages = detected
        else:
            software_languages = sorted(detected_set.intersection(control.get("languages", [])))

        bases = [
            {
                "guide_id": software_guide["id"],
                "guide": software_guide["name"],
                "control": control["software_control"],
                "applicability": control["applicability"],
                "languages": ["*"] if control["applicability"] == "common" else control.get("languages", []),
                "matched_languages": software_languages,
                "references": software_guide["references"],
            }
        ]
        applicable = bool(software_languages)
        if "python" in detected_set and control.get("python_control"):
            bases.append(
                {
                    "guide_id": python_guide["id"],
                    "guide": python_guide["name"],
                    "control": control["python_control"],
                    "applicability": "language-specific",
                    "languages": ["python"],
                    "matched_languages": ["python"],
                    "references": python_guide["references"],
                }
            )
            applicable = True

        matched_languages = sorted(
            {language for basis in bases for language in basis["matched_languages"]}
        )
        status = "pending" if applicable else "not_applicable"
        reason = ""
        if not applicable:
            expected = ", ".join(control.get("languages", [])) or "applicable implementation language"
            reason = f"No detected implementation language matches: {expected}"
        coverage.append(
            {
                "control_id": control["id"],
                "category": control["category"],
                "title": control["title"],
                "status": status,
                "matched_languages": matched_languages,
                "reviewed_files": [],
                "evidence": "",
                "reason": reason,
                "finding_ids": [],
                "bases": bases,
            }
        )
        if control["applicability"] == "language-conditioned":
            conditional_controls.append(
                {
                    "id": control["id"],
                    "title": control["title"],
                    "guide_id": software_guide["id"],
                    "languages": control.get("languages", []),
                    "enabled": bool(software_languages),
                    "matched_languages": software_languages,
                }
            )

    roots = sorted(
        {
            str(root)
            for raw in paths
            if (root := git_root(Path(raw).resolve())) is not None
        }
    )
    return {
        "schema_version": 2,
        "scope": [str(Path(raw).resolve()) for raw in paths],
        "git_worktrees": roots,
        "languages": [
            {
                "id": language,
                "count": len(files),
                "files": [str(path) for path in files],
            }
            for language, files in sorted(inventory.items())
            if files
        ],
        "guide_routes": guides,
        "language_conditioned_controls": conditional_controls,
        "coverage_contract": {
            "planning_statuses": routing["status_contract"]["planning"],
            "completed_statuses": routing["status_contract"]["completed"],
            "completion_rule": "No applicable control may remain pending.",
        },
        "coverage_summary": {
            "software_guide_controls": software_guide["control_count"],
            "python_guide_controls": python_guide["control_count"] if "python" in detected_set else 0,
            "merged_controls": len(coverage),
            "applicable": sum(item["status"] == "pending" for item in coverage),
            "not_applicable": sum(item["status"] == "not_applicable" for item in coverage),
        },
        "coverage": coverage,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", help="Files or directories to inventory")
    parser.add_argument("--routing", type=Path, default=DEFAULT_ROUTING)
    args = parser.parse_args()
    print(json.dumps(build_plan(args.paths, args.routing), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
