#!/usr/bin/env python3
"""Draft a per-issue verdict for an external SAST issue list using the analyzer.

Input TSV columns: no, 이슈이름, 파일경로, 줄번호 (paths relative to --repo-root).
Output TSV: one row per issue with 판정초안 and the analyzer evidence behind it.
--golden compares 판정초안 against a finished issue_result.tsv (no → 판정).
"""

from __future__ import annotations

import argparse
import ast
import csv
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import rule_packs  # noqa: E402
from analyzer.walk import analyze_file  # noqa: E402
from security_scan import JUDGED_TOGETHER, Visitor  # noqa: E402

ROUTING = Path(__file__).resolve().parent.parent / "references" / "control-routing.json"
ALIASES = {"경로조작": "path-traversal-resource-injection", "널포인터역참조": "null-pointer-dereference"}
VERDICT = {"confirmed": "확정", "advisory": "개선권고", "needs_review": "검토필요", "false_positive": "오탐"}
COLUMNS = ("no", "이슈이름", "파일경로", "줄번호", "control_id", "판정초안", "단독탐지", "근거", "rule_id", "source_line", "sink_line", "kind")


def _norm(title: str) -> str:
    return title.replace(" ", "")


def control_index() -> dict[str, str]:
    catalog = json.loads(ROUTING.read_text(encoding="utf-8"))["controls"]
    index = {_norm(c["title"]): c["id"] for c in catalog}
    index.update(ALIASES)
    return index


def _fail_closed_handler(tree: ast.AST, line: int) -> bool:
    """True when the except clause starting at `line` re-raises or exits the process."""
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and node.lineno == line:
            for stmt in node.body:
                if isinstance(stmt, ast.Raise):
                    return True
                if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                    callee = ast.unparse(stmt.value.func)
                    if callee in ("sys.exit", "os._exit", "exit", "quit"):
                        return True
    return False


def _matches(e, line: int, spans: dict) -> bool:
    """Does analyzer evidence explain the SAST line?

    Syntactic hits sit on one line (SAST sometimes reports the line after an
    `except`, so handlers get one line of slack). Semantic evidence covers its
    source..sink range only inside the function it was emitted for; a
    cross-function hit (caller -> helper sink) matches its two endpoints only.
    """
    if e.method == "python-syntactic":
        return line == e.sink_line or (e.sink_kind == "handler" and line == e.sink_line + 1)
    if line in (e.source_line, e.sink_line):
        return True
    span = spans.get(e.function)
    low, high = min(e.source_line, e.sink_line), max(e.source_line, e.sink_line)
    if span and not (span[0] <= low and high <= span[1]):
        return False  # endpoints straddle functions: no range
    return low - 1 <= line <= high + 1


def _family(control: str) -> str:
    return JUDGED_TOGETHER.get(control, control)


def _shape_lines(path: Path, tree: ast.AST | None) -> set[tuple[str, int]]:
    """(control family, line) pairs the shape layer flags on its own."""
    if tree is None:
        return set()
    visitor = Visitor(path)
    visitor.visit(tree)
    return {
        (_family(control_id), line)
        for start, end, _severity, control_id, _message, _symbol in visitor.items
        for line in range(start, end + 1)
    }


def _is_import_line(tree: ast.AST, line: int) -> bool:
    return any(isinstance(n, (ast.Import, ast.ImportFrom)) and n.lineno == line for n in ast.walk(tree))


def triage(issues_path: Path, repo_root: Path) -> list[dict]:
    packs = rule_packs.load_packs()
    controls = control_index()
    cache: dict[str, tuple[list, ast.AST | None]] = {}
    rows = []
    with open(issues_path, encoding="utf-8", newline="") as fh:
        for issue in csv.DictReader(fh, delimiter="\t"):
            rel = issue["파일경로"]
            line = int(issue["줄번호"])
            control = controls.get(_norm(issue["이슈이름"]), "")
            row = {
                "no": issue["no"], "이슈이름": issue["이슈이름"], "파일경로": rel, "줄번호": str(line),
                "control_id": control, "rule_id": "", "source_line": "", "sink_line": "", "kind": "",
            }
            if rel not in cache:
                path = repo_root / rel
                if path.exists() and path.suffix == ".py":
                    result = analyze_file(path, packs)
                    tree = None if result.parse_error else ast.parse(path.read_text(encoding="utf-8"))
                    spans = {f["qualname"]: (f["start_line"], f["end_line"]) for f in result.functions}
                    cache[rel] = (result.evidence + result.syntactic, tree, spans, _shape_lines(path, tree))
                else:
                    cache[rel] = ([], None, {}, set())
            evidence, tree, spans, shape_lines = cache[rel]
            hits = [e for e in evidence if _matches(e, line, spans)]
            # Would a review without this issue list have reached the line? Yes when the
            # analyzer judged it (any verdict) or the shape layer flags it for the same control.
            found_alone = any(_family(e.rule_id) == _family(control) for e in hits) or (
                (_family(control), line) in shape_lines
            )
            row["단독탐지"] = "O" if found_alone else "X"
            # Prefer evidence from the issue's own control, then the worst verdict.
            # Semantic evidence first, then the issue's own control, then the worst verdict.
            hits.sort(key=lambda e: (e.method == "python-syntactic", e.rule_id != control, ["confirmed", "needs_review", "advisory", "false_positive"].index(e.verdict_hint)))
            if hits:
                e = hits[0]
                layer = "syntactic" if e.method == "python-syntactic" else "semantic"
                row.update(
                    판정초안=VERDICT[e.verdict_hint],
                    근거=f"[{e.rule_id}/{layer}] {e.source_desc} → {e.sink_desc}; {e.unguarded_path}".strip("; "),
                    rule_id=e.rule_id, source_line=str(e.source_line), sink_line=str(e.sink_line), kind=e.sink_kind,
                )
            elif tree is None:
                row.update(판정초안="검토필요", 근거="파일 없음 또는 파싱 실패")
            elif control in packs and _fail_closed_handler(tree, line):
                row.update(판정초안="오탐", 근거="[fail-closed] 핸들러가 재전파(raise) 또는 프로세스를 종료함")
            elif control in packs and _is_import_line(tree, line):
                row.update(판정초안="오탐", 근거="[import] import 문 자체는 sink가 아님")
            elif control == "null-pointer-dereference":
                row.update(판정초안="오탐", 근거="[dataflow] 분석기가 Optional source→역참조 경로를 찾지 못함 (선행 가드 또는 non-None 계약)")
            elif control in packs and packs[control].get("syntactic", {}).get("silence_means") == "false_positive":
                row.update(판정초안="오탐", 근거="[local] 규칙팩이 모든 가이드 형태를 방출하는데 해당 라인에 증거 없음 — sink 아님")
            elif control in packs:
                row.update(판정초안="검토필요", 근거="규칙팩 분석기가 해당 라인에서 증거를 찾지 못함")
            else:
                row.update(판정초안="검토필요", 근거="규칙팩 없음 — 수동 판정 필요")
            rows.append(row)
    return rows


def load_golden(path: Path) -> dict[str, str]:
    with open(path, encoding="utf-8", newline="") as fh:
        return {r["no"]: r["판정"] for r in csv.DictReader(fh, delimiter="\t")}


def score(rows: list[dict], golden: dict[str, str]) -> dict:
    matrix: Counter = Counter()
    agree = total = 0
    for r in rows:
        truth = golden.get(r["no"])
        if truth is None:
            continue
        truth = truth.split("(")[0]  # "확정(재검토 추가발견)" → "확정"
        total += 1
        agree += truth == r["판정초안"]
        matrix[(r["이슈이름"], truth, r["판정초안"])] += 1
    return {"agree": agree, "total": total, "matrix": matrix}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("issues", type=Path)
    ap.add_argument("--repo-root", type=Path, default=Path("."))
    ap.add_argument("--output", type=Path, help="draft TSV path")
    ap.add_argument("--golden", type=Path, help="finished issue_result.tsv to score against")
    args = ap.parse_args()
    rows = triage(args.issues, args.repo_root.resolve())
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=COLUMNS, delimiter="\t")
            w.writeheader()
            w.writerows(rows)
    print("판정초안:", dict(Counter(r["판정초안"] for r in rows)))
    print(f"단독탐지(이슈 목록 없이 스킬이 같은 줄을 판정): {sum(r['단독탐지'] == 'O' for r in rows)}/{len(rows)}")
    if args.golden:
        s = score(rows, load_golden(args.golden))
        print(f"golden 일치: {s['agree']}/{s['total']}")
        print("이슈이름 | golden | 초안 | 건수")
        for (name, truth, draft), n in sorted(s["matrix"].items(), key=lambda x: -x[1]):
            print(f"  {name} | {truth} | {draft} | {n}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
