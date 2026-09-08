#!/usr/bin/env python3
"""Semantic verification gate: findings must match rule-pack evidence contracts."""

from __future__ import annotations

import ast
from pathlib import Path


class GateError(ValueError):
    pass


SINK_NODE_KINDS = {
    "attribute": (ast.Attribute,),
    "method": (ast.Attribute, ast.Call),
    "subscript": (ast.Subscript,),
    "call": (ast.Call,),
    "literal": (ast.Constant,),
    "iterate": (ast.For, ast.AsyncFor, ast.comprehension, ast.ListComp, ast.SetComp,
                ast.GeneratorExp, ast.DictComp),
    "arith": (ast.BinOp, ast.AugAssign),
    # Statement-level sinks: an except handler's exit is the sink for the
    # exception-handling controls, so the gate must be able to verify it.
    "return": (ast.Return,),
    "pass": (ast.Pass, ast.Continue, ast.Break),
    "handler": (ast.ExceptHandler,),
}


def _sink_node_exists(source: str, line: int, sink_kinds: set[str]) -> bool:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False
    node_types = tuple(
        node_type
        for kind in sink_kinds
        for node_type in SINK_NODE_KINDS.get(kind, ())
    )
    if not node_types:
        return False
    for node in ast.walk(tree):
        if getattr(node, "lineno", None) == line and isinstance(node, node_types):
            return True
    return False


def _evidence_index(manifest: dict) -> dict:
    """(rule_id, file, sink_line) -> set of proven source lines."""
    index: dict[tuple, set] = {}
    for candidate in manifest.get("candidates", []):
        if candidate.get("kind") != "python-analyzer":
            continue
        evidence = candidate.get("evidence") or {}
        sink = evidence.get("sink") or {}
        source = evidence.get("source") or {}
        key = (candidate.get("control_id"), candidate.get("file"), sink.get("line"))
        index.setdefault(key, set()).add(source.get("line"))
    return index


def gate_findings(findings: list[dict], manifest: dict, repo_root: Path, packs: dict) -> None:
    """Stamp verification_method on each finding; raise GateError on violations."""
    evidence = _evidence_index(manifest)
    repo_root = Path(repo_root).resolve()
    for finding in findings:
        finding_id = finding.get("id", "<unknown>")
        control_ids = [basis.get("control_id") for basis in finding.get("bases", [])]
        pack = next((packs[cid] for cid in control_ids if cid in packs), None)
        if pack is None:
            finding["verification_method"] = "manual"
            continue
        rule_id = pack["rule_id"]
        proof_level = pack["proof_level"]
        if proof_level == "architectural":
            raise GateError(
                f"finding {finding_id}: control {rule_id} is architectural-level; "
                "record it as a needs_review manual check, not a finding"
            )
        flow = finding.get("flow")
        if not isinstance(flow, dict):
            raise GateError(
                f"finding {finding_id}: control {rule_id} has a rule pack; "
                "a flow object (source/sink/guards/unguarded_path) is required"
            )
        for field in pack["required_evidence"][proof_level]:
            if field not in flow:
                raise GateError(f"finding {finding_id}: flow.{field} is required for {rule_id}")
        sink = flow["sink"]
        sink_line = sink.get("line")
        if not isinstance(sink_line, int) or not (
            finding["start_line"] <= sink_line <= finding["end_line"]
        ):
            raise GateError(
                f"finding {finding_id}: flow.sink.line must sit inside the finding range"
            )
        target = (repo_root / finding["file"]).resolve()
        try:
            target.relative_to(repo_root)
        except ValueError as exc:
            raise GateError(f"finding {finding_id}: file escapes the repository") from exc
        try:
            source_text = target.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise GateError(f"finding {finding_id}: cannot read target: {exc}") from exc
        pack_sink_kinds = {item["kind"] for item in pack["sinks"]}
        claimed_kind = sink.get("kind")
        if claimed_kind not in pack_sink_kinds:
            raise GateError(
                f"finding {finding_id}: sink kind {claimed_kind!r} is not defined by {rule_id}"
            )
        if not _sink_node_exists(source_text, sink_line, {claimed_kind}):
            raise GateError(
                f"finding {finding_id}: no {claimed_kind} sink node exists at "
                f"{finding['file']}:{sink_line}"
            )
        if proof_level == "dataflow":
            proven_sources = evidence.get((rule_id, finding["file"], sink_line), set())
            claimed_source = (flow.get("source") or {}).get("line")
            if claimed_source not in proven_sources:
                raise GateError(
                    f"finding {finding_id}: the analyzer did not prove source line "
                    f"{claimed_source} -> sink line {sink_line} for {rule_id}; "
                    "disposition the candidate as needs_review instead of filing a "
                    "confirmed finding"
                )
            finding["verification_method"] = "analyzer"
        else:
            finding["verification_method"] = "ast-local"
