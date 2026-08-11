#!/usr/bin/env python3
"""Export a finished review session as findings.tsv and SECURE-REVIEW.md."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

TSV_HEADER = ("no", "판정", "위험도", "이슈이름", "파일경로", "줄번호", "링크", "조치")

VERDICT_LABEL = {"confirmed": "확정", "advisory": "개선권고"}

SEVERITY_LABEL = {"critical": "치명", "high": "높음", "medium": "보통", "low": "낮음"}


def _cell(value) -> str:
    """One TSV cell: tabs and newlines would break the row, so collapse them."""
    return " ".join(str(value).split())


def _rows(review: dict) -> list[dict]:
    rows = []
    for finding in review.get("findings", []):
        rows.append({
            "verdict": "confirmed",
            "severity": finding["severity"],
            "title": finding.get("title", ""),
            "file": finding["file"],
            "line": finding["start_line"],
            "action": finding.get("reason", ""),
        })
    for advisory in review.get("advisories", []):
        rows.append({
            "verdict": "advisory",
            "severity": advisory["severity"],
            "title": advisory["title"],
            "file": advisory["file"],
            "line": advisory["start_line"],
            "action": advisory["action"],
        })
    return rows


def write_tsv(review: dict, path: Path) -> Path:
    lines = ["\t".join(TSV_HEADER)]
    for index, row in enumerate(_rows(review), start=1):
        link = f"{row['file']}:{row['line']}" if row["file"] else ""
        lines.append("\t".join(_cell(value) for value in (
            index,
            VERDICT_LABEL[row["verdict"]],
            SEVERITY_LABEL[row["severity"]],
            row["title"],
            row["file"],
            row["line"],
            link,
            row["action"],
        )))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def write_markdown(review: dict, path: Path) -> Path:
    findings = review.get("findings", [])
    advisories = review.get("advisories", [])
    coverage = review.get("coverage", [])
    out: list[str] = []
    out.append(f"# {review.get('title', 'Secure code review')}")
    out.append("")
    out.append(f"- **대상**: `{review.get('repo_name', '')}`")
    out.append("- **기준**: 2021 소프트웨어 보안약점 진단가이드 + 2022 Python 시큐어코딩 가이드")
    out.append("- **상태**: 검토용 산출물 — 반영 여부는 리뷰 앱에서 결정합니다.")
    out.append("")
    out.append("## 1. 요약")
    out.append("")
    out.append("| 판정 | 건수 |")
    out.append("|---|---:|")
    out.append(f"| **확정** | {len(findings)} |")
    out.append(f"| **개선권고** | {len(advisories)} |")
    out.append("")
    out.append("| 항목 상태 | 건수 |")
    out.append("|---|---:|")
    for status in ("found", "not_found", "needs_review", "not_applicable"):
        out.append(f"| {status} | {sum(item['status'] == status for item in coverage)} |")
    out.append("")

    out.append("## 2. 확정 findings")
    out.append("")
    if not findings:
        out.append("확정된 취약점이 없습니다.")
        out.append("")
    for finding in findings:
        out.append(f"### {finding['id']} · {finding.get('title', '')}")
        out.append("")
        out.append(f"- **위치**: `{finding['file']}:{finding['start_line']}`")
        out.append(f"- **위험도**: {SEVERITY_LABEL[finding['severity']]}")
        out.append(f"- **분류**: {finding.get('category', '')}")
        out.append("")
        out.append(f"**근거**: {finding.get('evidence', '')}")
        out.append("")
        out.append("**AS-IS**")
        out.append("")
        out.append("```")
        out.append(finding.get("as_is", "").rstrip("\n"))
        out.append("```")
        out.append("")
        out.append("**TO-BE**")
        out.append("")
        out.append("```")
        out.append(finding.get("to_be", "").rstrip("\n"))
        out.append("```")
        out.append("")
        out.append(f"**닫히는 이유**: {finding.get('reason', '')}")
        out.append("")

    out.append("## 3. 개선권고")
    out.append("")
    if not advisories:
        out.append("개선권고 항목이 없습니다.")
        out.append("")
    grouped: dict[str, list[dict]] = {}
    for advisory in advisories:
        grouped.setdefault(advisory["file"] or "(저장소 전역)", []).append(advisory)
    for file_name in sorted(grouped):
        out.append(f"### `{file_name}`")
        out.append("")
        out.append("| 줄 | 위험도 | 항목 | 조치 |")
        out.append("|---:|---|---|---|")
        for advisory in sorted(grouped[file_name], key=lambda item: item["start_line"]):
            out.append(
                f"| {advisory['start_line']} | {SEVERITY_LABEL[advisory['severity']]} "
                f"| {advisory['title']} | {_cell(advisory['action'])} |"
            )
        out.append("")

    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    return path


def export_review(review: dict, output_dir: Path) -> dict[str, Path]:
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    return {
        "tsv": write_tsv(review, output_dir / "findings.tsv"),
        "markdown": write_markdown(review, output_dir / "SECURE-REVIEW.md"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--session", type=Path, required=True, help="review session directory")
    parser.add_argument("--output", type=Path, required=True, help="directory to write into")
    args = parser.parse_args()
    review = json.loads((args.session / "review.json").read_text(encoding="utf-8"))
    result = export_review(review, args.output)
    print(json.dumps({key: str(value) for key, value in result.items()}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
