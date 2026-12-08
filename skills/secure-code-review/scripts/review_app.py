#!/usr/bin/env python3
"""Prepare, serve, and safely apply interactive secure-code-review sessions."""

from __future__ import annotations

import argparse
import ast
import difflib
import functools
import hashlib
import json
import mimetypes
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath

SCRIPT_ROOT = Path(__file__).resolve().parent
if str(SCRIPT_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPT_ROOT))
import rule_packs
from finding_gate import GateError, gate_findings
from review_audit import build_manifest, build_template, validate_analysis


SKILL_ROOT = Path(__file__).resolve().parents[1]
ASSET_ROOT = SKILL_ROOT / "assets" / "review-app"
MAX_BODY_BYTES = 1024 * 1024
ALLOWED_SEVERITIES = {"critical", "high", "medium", "low"}
ALLOWED_DECISIONS = {"open", "accepted", "rejected", "dismissed", "applied"}
ALLOWED_APPLICABILITY = {"common", "language-conditioned", "language-specific"}
ALLOWED_COVERAGE_STATUSES = {"found", "not_found", "not_applicable", "needs_review"}
PYTHON_GUIDE_ID = "python-secure-coding-guide-2022"
SOFTWARE_GUIDE_ID = "software-security-guide-2021"
GUIDE_NAMES = {
    PYTHON_GUIDE_ID: "Python 시큐어코딩 가이드 2022",
    SOFTWARE_GUIDE_ID: "소프트웨어 보안약점 진단가이드 2021",
}
CONTROL_ROUTING = json.loads(
    (SKILL_ROOT / "references" / "control-routing.json").read_text(encoding="utf-8")
)
CONTROL_CATALOG = {item["id"]: item for item in CONTROL_ROUTING["controls"]}
LANGUAGE_BY_SUFFIX = {
    ".py": "python", ".pyi": "python", ".pyw": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".cs": "csharp",
    ".go": "go", ".rs": "rust", ".swift": "swift", ".rb": "ruby", ".php": "php",
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp",
    ".hpp": "cpp", ".hh": "cpp", ".m": "objective-c", ".mm": "objective-c",
    ".scala": "scala", ".sh": "shell", ".bash": "shell", ".zsh": "shell",
    ".sql": "sql", ".html": "markup", ".htm": "markup", ".vue": "vue", ".svelte": "svelte",
    ".yaml": "configuration", ".yml": "configuration", ".json": "configuration",
    ".toml": "configuration", ".xml": "configuration", ".ini": "configuration",
    ".cfg": "configuration", ".conf": "configuration", ".properties": "configuration",
    ".md": "documentation", ".txt": "documentation",
}
LANGUAGE_BY_NAME = {
    "Dockerfile": "container", "Containerfile": "container", "Makefile": "build",
    "Pipfile": "configuration", "Gemfile": "configuration", "Procfile": "configuration",
    ".env": "configuration", "requirements.txt": "configuration", "pyproject.toml": "configuration",
    "package.json": "configuration", "package-lock.json": "configuration",
    "go.mod": "configuration", "Cargo.toml": "configuration",
}


class ReviewError(Exception):
    """A safe, user-facing review error."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ReviewError(f"could not read JSON from {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ReviewError("review input must be a JSON object")
    return value


def write_json_atomic(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, raw_temp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    temp_path = Path(raw_temp)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            json.dump(value, output, ensure_ascii=False, indent=2)
            output.write("\n")
        os.replace(temp_path, path)
    finally:
        if temp_path.exists():
            temp_path.unlink()


def contained_file(repo_root: Path, relative: str) -> Path:
    pure = PurePosixPath(relative)
    if pure.is_absolute() or not pure.parts or ".." in pure.parts:
        raise ReviewError(f"unsafe finding path: {relative!r}")
    if ".git" in pure.parts:
        raise ReviewError(f"finding path must not target Git metadata: {relative!r}")
    raw_candidate = repo_root
    for part in pure.parts:
        raw_candidate = raw_candidate / part
        if raw_candidate.is_symlink():
            raise ReviewError(f"finding path must not contain symlinks: {relative!r}")
    candidate = raw_candidate.resolve()
    try:
        candidate.relative_to(repo_root)
    except ValueError as exc:
        raise ReviewError(f"finding path leaves repository: {relative!r}") from exc
    if not candidate.is_file():
        raise ReviewError(f"finding target must be a regular file: {relative!r}")
    return candidate


# Every coverage row lists its reviewed files, so one file is asked about once
# per control. prepare_session clears the cache so each session re-reads Git.
@functools.lru_cache(maxsize=None)
def git_ignored(repo_root: Path, relative: str) -> bool:
    """Return whether Git excludes an untracked path under standard ignore rules."""
    try:
        worktree = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--is-inside-work-tree"],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if worktree.returncode != 0 or worktree.stdout.strip() != "true":
        return False

    try:
        result = subprocess.run(
            ["git", "-C", str(repo_root), "check-ignore", "--quiet", "--", relative],
            check=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ReviewError(f"could not evaluate Git ignore rules for {relative!r}: {exc}") from exc
    if result.returncode == 0:
        return True
    if result.returncode == 1:
        return False
    detail = result.stderr.strip() or f"git check-ignore exited with {result.returncode}"
    raise ReviewError(f"could not evaluate Git ignore rules for {relative!r}: {detail}")


def language_for_finding(relative: str) -> str | None:
    path = PurePosixPath(relative)
    return LANGUAGE_BY_NAME.get(path.name, LANGUAGE_BY_SUFFIX.get(path.suffix.lower()))


def validate_basis(value, finding_id: str, language: str) -> dict:
    if not isinstance(value, dict):
        raise ReviewError(f"finding {finding_id}: basis must be an object")
    for key in ("control_id", "guide", "control", "title"):
        if not isinstance(value.get(key), str) or not value[key].strip():
            raise ReviewError(f"finding {finding_id}: basis.{key} is required")
    control_id = value["control_id"]
    control = CONTROL_CATALOG.get(control_id)
    if control is None:
        raise ReviewError(f"finding {finding_id}: unknown basis.control_id {control_id!r}")
    guide_id = value.get("guide_id")
    if not isinstance(guide_id, str) or not guide_id.strip():
        guide_id = PYTHON_GUIDE_ID if "python" in value["guide"].lower() else SOFTWARE_GUIDE_ID
    if guide_id not in GUIDE_NAMES:
        raise ReviewError(f"finding {finding_id}: unsupported basis.guide_id {guide_id!r}")
    if value["guide"] != GUIDE_NAMES[guide_id]:
        raise ReviewError(
            f"finding {finding_id}: basis.guide does not match {guide_id}"
        )
    applicability = value.get("applicability")
    if applicability is None:
        applicability = "language-specific" if guide_id == PYTHON_GUIDE_ID else "common"
    if applicability not in ALLOWED_APPLICABILITY:
        raise ReviewError(
            f"finding {finding_id}: unsupported basis.applicability {applicability!r}"
        )
    languages = value.get("languages")
    if languages is None:
        languages = [language] if applicability == "language-specific" else ["*"]
    if not isinstance(languages, list) or not languages or not all(
        isinstance(item, str) and item.strip() for item in languages
    ):
        raise ReviewError(f"finding {finding_id}: basis.languages must be a non-empty string array")
    if applicability == "language-specific" and language not in languages:
        raise ReviewError(
            f"finding {finding_id}: {language} is outside basis.languages"
        )
    if applicability == "common" and "*" not in languages:
        raise ReviewError(f"finding {finding_id}: common basis.languages must include '*'")
    if guide_id == PYTHON_GUIDE_ID and (
        language != "python" or applicability != "language-specific"
    ):
        raise ReviewError(
            f"finding {finding_id}: the Python guide must be language-specific Python guidance"
        )
    if applicability == "language-conditioned" and language not in languages:
        raise ReviewError(
            f"finding {finding_id}: {language} is outside basis.languages"
        )
    expected_control = (
        control.get("python_control") if guide_id == PYTHON_GUIDE_ID else control["software_control"]
    )
    if value["control"] != expected_control or value["title"] != control["title"]:
        raise ReviewError(
            f"finding {finding_id}: basis does not match catalog control {control_id!r}"
        )
    return {
        "control_id": control_id,
        "guide_id": guide_id,
        "guide": value["guide"],
        "control": value["control"],
        "title": value["title"],
        "reference": value.get("reference", ""),
        "applicability": applicability,
        "languages": languages,
    }


def validate_bases(raw: dict, finding_id: str, language: str) -> list[dict]:
    values = raw.get("bases")
    if values is None and raw.get("basis") is not None:
        values = [raw["basis"]]
    if not isinstance(values, list) or not values:
        raise ReviewError(f"finding {finding_id}: bases must be a non-empty array")
    normalized = [validate_basis(value, finding_id, language) for value in values]
    seen = set()
    unique = []
    for basis in normalized:
        key = (basis["control_id"], basis["guide_id"], basis["control"])
        if key not in seen:
            seen.add(key)
            unique.append(basis)
    return unique


def build_diff_rows(
    source: str, start_line: int, end_line: int, replacement: str, context_lines: int = 3
) -> list[dict]:
    """Build aligned, line-numbered rows for a side-by-side diff."""
    source_lines = source.splitlines()
    old_lines = source_lines[start_line - 1 : end_line]
    new_lines = replacement.splitlines()
    rows: list[dict] = []

    def append_row(old_line, old_text, old_kind, new_line, new_text, new_kind):
        rows.append(
            {
                "old": {"line": old_line, "text": old_text, "kind": old_kind},
                "new": {"line": new_line, "text": new_text, "kind": new_kind},
            }
        )

    context_start = max(0, start_line - 1 - context_lines)
    for index in range(context_start, start_line - 1):
        append_row(index + 1, source_lines[index], "context", index + 1, source_lines[index], "context")

    matcher = difflib.SequenceMatcher(a=old_lines, b=new_lines, autojunk=False)
    for tag, old_start, old_end, new_start, new_end in matcher.get_opcodes():
        if tag == "equal":
            for offset in range(old_end - old_start):
                old_number = start_line + old_start + offset
                new_number = start_line + new_start + offset
                text = old_lines[old_start + offset]
                append_row(old_number, text, "context", new_number, text, "context")
            continue

        old_count = old_end - old_start
        new_count = new_end - new_start
        for offset in range(max(old_count, new_count)):
            has_old = offset < old_count
            has_new = offset < new_count
            append_row(
                start_line + old_start + offset if has_old else None,
                old_lines[old_start + offset] if has_old else "",
                "delete" if has_old else "empty",
                start_line + new_start + offset if has_new else None,
                new_lines[new_start + offset] if has_new else "",
                "insert" if has_new else "empty",
            )

    line_delta = len(new_lines) - len(old_lines)
    context_end = min(len(source_lines), end_line + context_lines)
    for index in range(end_line, context_end):
        append_row(
            index + 1,
            source_lines[index],
            "context",
            index + 1 + line_delta,
            source_lines[index],
            "context",
        )

    return rows


def normalize_finding(raw: dict, repo_root: Path, seen_ids: set[str]) -> dict:
    if not isinstance(raw, dict):
        raise ReviewError("each finding must be an object")
    finding_id = raw.get("id")
    if not isinstance(finding_id, str) or not finding_id.strip():
        raise ReviewError("each finding requires a non-empty id")
    if finding_id in seen_ids:
        raise ReviewError(f"duplicate finding id: {finding_id}")
    seen_ids.add(finding_id)

    severity = str(raw.get("severity", "")).lower()
    if severity not in ALLOWED_SEVERITIES:
        raise ReviewError(f"finding {finding_id}: unsupported severity {severity!r}")
    relative = raw.get("file")
    if not isinstance(relative, str):
        raise ReviewError(f"finding {finding_id}: file is required")
    language = language_for_finding(relative)
    if language is None:
        raise ReviewError(
            f"finding {finding_id}: unsupported text target {relative!r}; "
            "add an explicit language mapping before reviewing this file type"
        )
    declared_language = raw.get("language")
    if declared_language is not None and declared_language != language:
        raise ReviewError(
            f"finding {finding_id}: declared language {declared_language!r} "
            f"does not match {relative!r} ({language})"
        )
    target = contained_file(repo_root, relative)
    if git_ignored(repo_root, relative):
        raise ReviewError(
            f"finding {finding_id}: target is excluded by Git ignore rules: {relative!r}"
        )
    try:
        source_bytes = target.read_bytes()
        source = source_bytes.decode("utf-8")
    except (OSError, UnicodeError) as exc:
        raise ReviewError(f"finding {finding_id}: target must be UTF-8 text: {exc}") from exc

    start = raw.get("start_line")
    end = raw.get("end_line")
    if not isinstance(start, int) or not isinstance(end, int) or start < 1 or end < start:
        raise ReviewError(f"finding {finding_id}: invalid line range")
    lines = source.splitlines(keepends=True)
    if end > len(lines):
        raise ReviewError(f"finding {finding_id}: line range exceeds {relative}")
    segment = "".join(lines[start - 1 : end])
    as_is = raw.get("as_is")
    if not isinstance(as_is, str) or as_is != segment:
        raise ReviewError(
            f"finding {finding_id}: as_is must exactly match {relative}:{start}-{end}"
        )
    to_be = raw.get("to_be")
    if not isinstance(to_be, str):
        raise ReviewError(f"finding {finding_id}: to_be must be a string")
    if to_be == as_is:
        raise ReviewError(f"finding {finding_id}: to_be must change the reviewed code")

    updated_source = "".join(lines[: start - 1]) + to_be + "".join(lines[end:])
    if language == "python":
        try:
            ast.parse(updated_source, filename=relative)
        except SyntaxError as exc:
            location = f"line {exc.lineno}" if exc.lineno else "unknown line"
            raise ReviewError(
                f"finding {finding_id}: to_be does not produce valid Python "
                f"({location}: {exc.msg})"
            ) from exc

    patch = raw.get("patch")
    if language == "python" and not isinstance(patch, dict):
        raise ReviewError(
            f"finding {finding_id}: patch is required for an interactive Python finding"
        )
    normalized_patch = None
    if patch is not None:
        if not isinstance(patch, dict):
            raise ReviewError(f"finding {finding_id}: patch must be an object or null")
        old_text = patch.get("old_text")
        new_text = patch.get("new_text")
        if old_text != as_is or not isinstance(new_text, str) or new_text != to_be:
            raise ReviewError(
                f"finding {finding_id}: patch must exactly match as_is and to_be"
            )
        normalized_patch = {
            "old_text": old_text,
            "new_text": new_text,
            "old_text_sha256": sha256_bytes(old_text.encode("utf-8")),
        }

    required_text = ("category", "title", "evidence", "reason")
    for key in required_text:
        if not isinstance(raw.get(key), str) or not raw[key].strip():
            raise ReviewError(f"finding {finding_id}: {key} is required")

    fingerprint_material = "\0".join(
        [relative, str(start), str(end), raw["category"], as_is]
    ).encode("utf-8")
    verification = raw.get("verification", [])
    if not isinstance(verification, list) or not all(
        isinstance(item, str) for item in verification
    ):
        raise ReviewError(f"finding {finding_id}: verification must be a string array")
    bases = validate_bases(raw, finding_id, language)
    guide_ids = sorted({basis["guide_id"] for basis in bases})
    guide_names = sorted({basis["guide"] for basis in bases})
    applicability = sorted({basis["applicability"] for basis in bases})
    apply_supported = language == "python" and normalized_patch is not None

    return {
        "id": finding_id,
        "fingerprint": sha256_bytes(fingerprint_material),
        "severity": severity,
        "category": raw["category"],
        "title": raw["title"],
        "file": relative,
        "language": language,
        "guide_ids": guide_ids,
        "guide_names": guide_names,
        "applicability": applicability,
        "start_line": start,
        "end_line": end,
        "evidence": raw["evidence"],
        "attack_scenario": raw.get("attack_scenario", ""),
        "impact": raw.get("impact", ""),
        "reason": raw["reason"],
        "bases": bases,
        "flow": raw.get("flow"),
        "verification_method": raw.get("verification_method"),
        "as_is": as_is,
        "to_be": to_be,
        "diff_rows": build_diff_rows(source, start, end, to_be),
        "patch": normalized_patch,
        "apply_supported": apply_supported,
        "patch_validator": "python-ast" if apply_supported else None,
        "verification": verification,
        "decision": "open",
        "comment": "",
        "applied_at": None,
    }


def normalize_coverage_basis(value, control: dict, control_id: str) -> dict:
    if not isinstance(value, dict):
        raise ReviewError(f"coverage {control_id}: each basis must be an object")
    guide_id = value.get("guide_id")
    if guide_id not in GUIDE_NAMES:
        raise ReviewError(f"coverage {control_id}: unsupported guide_id {guide_id!r}")
    if value.get("guide") != GUIDE_NAMES[guide_id]:
        raise ReviewError(f"coverage {control_id}: guide does not match {guide_id}")
    expected_control = (
        control.get("python_control") if guide_id == PYTHON_GUIDE_ID else control["software_control"]
    )
    if not expected_control or value.get("control") != expected_control:
        raise ReviewError(f"coverage {control_id}: guide control does not match the catalog")
    applicability = value.get("applicability")
    if applicability not in ALLOWED_APPLICABILITY:
        raise ReviewError(f"coverage {control_id}: unsupported applicability {applicability!r}")
    languages = value.get("languages")
    if not isinstance(languages, list) or not languages or not all(
        isinstance(item, str) and item.strip() for item in languages
    ):
        raise ReviewError(f"coverage {control_id}: basis.languages must be a non-empty array")
    if guide_id == PYTHON_GUIDE_ID and (
        applicability != "language-specific" or languages != ["python"]
    ):
        raise ReviewError(f"coverage {control_id}: Python guide basis must target Python only")
    references = value.get("references", [])
    if not isinstance(references, list) or not all(
        isinstance(item, str) and item.strip() for item in references
    ):
        raise ReviewError(f"coverage {control_id}: basis.references must be a string array")
    matched = value.get("matched_languages", [])
    if not isinstance(matched, list) or not all(
        isinstance(item, str) and item.strip() for item in matched
    ):
        raise ReviewError(f"coverage {control_id}: basis.matched_languages must be a string array")
    return {
        "guide_id": guide_id,
        "guide": GUIDE_NAMES[guide_id],
        "control": expected_control,
        "applicability": applicability,
        "languages": list(dict.fromkeys(languages)),
        "matched_languages": list(dict.fromkeys(matched)),
        "references": list(dict.fromkeys(references)),
    }


def normalize_coverage(raw_coverage, repo_root: Path, findings: list[dict]) -> list[dict]:
    if not isinstance(raw_coverage, list):
        raise ReviewError("review input requires a coverage array")
    finding_by_id = {item["id"]: item for item in findings}
    seen: set[str] = set()
    normalized = []
    for raw in raw_coverage:
        if not isinstance(raw, dict):
            raise ReviewError("each coverage item must be an object")
        control_id = raw.get("control_id")
        if not isinstance(control_id, str) or not control_id.strip():
            raise ReviewError("each coverage item requires a control_id")
        if control_id in seen:
            raise ReviewError(f"duplicate coverage control_id: {control_id}")
        seen.add(control_id)
        control = CONTROL_CATALOG.get(control_id)
        if control is None:
            raise ReviewError(f"unknown coverage control_id: {control_id}")
        if raw.get("category") != control["category"] or raw.get("title") != control["title"]:
            raise ReviewError(f"coverage {control_id}: category/title do not match the catalog")
        status = raw.get("status")
        if status not in ALLOWED_COVERAGE_STATUSES:
            raise ReviewError(
                f"coverage {control_id}: status must be a completed coverage status"
            )
        matched_languages = raw.get("matched_languages")
        if not isinstance(matched_languages, list) or not all(
            isinstance(item, str) and item.strip() for item in matched_languages
        ):
            raise ReviewError(f"coverage {control_id}: matched_languages must be a string array")
        reviewed_files = raw.get("reviewed_files")
        if not isinstance(reviewed_files, list) or not all(
            isinstance(item, str) and item.strip() for item in reviewed_files
        ):
            raise ReviewError(f"coverage {control_id}: reviewed_files must be a string array")
        reviewed_files = list(dict.fromkeys(reviewed_files))
        for relative in reviewed_files:
            contained_file(repo_root, relative)
            if git_ignored(repo_root, relative):
                raise ReviewError(
                    f"coverage {control_id}: reviewed file is excluded by Git: {relative!r}"
                )
        evidence = raw.get("evidence")
        reason = raw.get("reason")
        if not isinstance(evidence, str) or not isinstance(reason, str):
            raise ReviewError(f"coverage {control_id}: evidence and reason must be strings")
        finding_ids = raw.get("finding_ids")
        if not isinstance(finding_ids, list) or not all(
            isinstance(item, str) and item.strip() for item in finding_ids
        ) or len(set(finding_ids)) != len(finding_ids):
            raise ReviewError(f"coverage {control_id}: finding_ids must be a unique string array")
        unknown_findings = [item for item in finding_ids if item not in finding_by_id]
        if unknown_findings:
            raise ReviewError(
                f"coverage {control_id}: unknown finding_ids {unknown_findings}"
            )
        bases = raw.get("bases")
        if not isinstance(bases, list) or not bases:
            raise ReviewError(f"coverage {control_id}: bases must be a non-empty array")
        normalized_bases = [normalize_coverage_basis(item, control, control_id) for item in bases]
        basis_keys = [(item["guide_id"], item["control"]) for item in normalized_bases]
        if len(set(basis_keys)) != len(basis_keys):
            raise ReviewError(f"coverage {control_id}: duplicate guide basis")
        reviewed_scope_sha256 = raw.get("reviewed_scope_sha256")
        if not isinstance(reviewed_scope_sha256, str) or len(reviewed_scope_sha256) != 64:
            raise ReviewError(f"coverage {control_id}: reviewed_scope_sha256 is required")
        candidate_ids = raw.get("candidate_ids")
        if not isinstance(candidate_ids, list) or not all(
            isinstance(item, str) and item.strip() for item in candidate_ids
        ) or len(set(candidate_ids)) != len(candidate_ids):
            raise ReviewError(f"coverage {control_id}: candidate_ids must be a unique string array")
        manual_check_ids = raw.get("manual_check_ids")
        if not isinstance(manual_check_ids, list) or not all(
            isinstance(item, str) and item.strip() for item in manual_check_ids
        ) or len(set(manual_check_ids)) != len(manual_check_ids):
            raise ReviewError(f"coverage {control_id}: manual_check_ids must be a unique string array")
        advisory_count = raw.get("advisory_count")
        if not isinstance(advisory_count, int) or isinstance(advisory_count, bool) or advisory_count < 0:
            raise ReviewError(
                f"coverage {control_id}: advisory_count must be a non-negative integer"
            )

        if status == "found" and (not finding_ids or not evidence.strip()):
            raise ReviewError(f"coverage {control_id}: found requires evidence and finding_ids")
        if status == "not_found" and (finding_ids or not evidence.strip()):
            raise ReviewError(f"coverage {control_id}: not_found requires evidence and no findings")
        if status == "not_applicable" and (finding_ids or not reason.strip()):
            raise ReviewError(f"coverage {control_id}: not_applicable requires a reason")
        if status == "needs_review" and (finding_ids or not evidence.strip() or not reason.strip()):
            raise ReviewError(
                f"coverage {control_id}: needs_review requires evidence, reason, and no findings"
            )

        normalized.append(
            {
                "control_id": control_id,
                "category": control["category"],
                "title": control["title"],
                "status": status,
                "matched_languages": list(dict.fromkeys(matched_languages)),
                "reviewed_files": reviewed_files,
                "evidence": evidence,
                "reason": reason,
                "finding_ids": finding_ids,
                "advisory_count": advisory_count,
                "reviewed_scope_sha256": reviewed_scope_sha256,
                "candidate_ids": candidate_ids,
                "manual_check_ids": manual_check_ids,
                "bases": normalized_bases,
                "guide_ids": sorted({item["guide_id"] for item in normalized_bases}),
                "guide_names": sorted({item["guide"] for item in normalized_bases}),
            }
        )

    missing = sorted(set(CONTROL_CATALOG) - seen)
    extra = sorted(seen - set(CONTROL_CATALOG))
    if missing or extra:
        raise ReviewError(
            f"coverage must contain the complete 49-control catalog; missing={missing}, extra={extra}"
        )
    by_control = {item["control_id"]: item for item in normalized}
    for finding in findings:
        finding_bases_by_control: dict[str, set[str]] = {}
        for basis in finding["bases"]:
            coverage = by_control[basis["control_id"]]
            if coverage["status"] != "found" or finding["id"] not in coverage["finding_ids"]:
                raise ReviewError(
                    f"finding {finding['id']}: coverage {basis['control_id']} must be found and link the finding"
                )
            if basis["guide_id"] not in coverage["guide_ids"]:
                raise ReviewError(
                    f"finding {finding['id']}: guide basis is absent from coverage {basis['control_id']}"
                )
            finding_bases_by_control.setdefault(basis["control_id"], set()).add(
                basis["guide_id"]
            )
        for control_id, actual_guides in finding_bases_by_control.items():
            coverage = by_control[control_id]
            expected_guides = {
                basis["guide_id"]
                for basis in coverage["bases"]
                if finding["language"] in basis["matched_languages"]
            }
            if actual_guides != expected_guides:
                raise ReviewError(
                    f"finding {finding['id']}: bases for {control_id} must include all applicable guides"
                )
    return normalized


def default_session_dir(repo_root: Path, run_id: str) -> Path:
    root_hash = sha256_bytes(str(repo_root).encode("utf-8"))[:12]
    return Path(tempfile.gettempdir()) / "secure-code-review" / root_hash / run_id


SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def build_advisories(audit: dict, manifest: dict) -> list[dict]:
    """Advisory dispositions joined to their manifest candidate or control.

    An advisory is a guide violation with no demonstrated exploitable path. It
    carries no finding and no patch, so it never reaches the Apply path.
    """
    candidates = {item["id"]: item for item in manifest["candidates"]}
    controls = {item["manual_check_id"]: item for item in manifest["controls"]}
    rows = []
    for item in audit["candidate_dispositions"]:
        if item["status"] != "advisory":
            continue
        candidate = candidates[item["candidate_id"]]
        control = CONTROL_CATALOG[candidate["control_id"]]
        rows.append({
            "id": item["candidate_id"],
            "control_id": candidate["control_id"],
            "title": control["title"],
            "category": control["category"],
            "file": candidate["file"],
            "start_line": candidate["start_line"],
            "end_line": candidate["end_line"],
            "severity": item["severity"],
            "action": item["advisory_action"],
            "guide_basis": list(item["guide_basis"]),
            "evidence": item["evidence"],
        })
    for item in audit["manual_check_dispositions"]:
        if item["status"] != "advisory":
            continue
        control_id = controls[item["check_id"]]["control_id"]
        control = CONTROL_CATALOG[control_id]
        rows.append({
            "id": item["check_id"],
            "control_id": control_id,
            "title": control["title"],
            "category": control["category"],
            "file": "",
            "start_line": 0,
            "end_line": 0,
            "severity": item["severity"],
            "action": item["advisory_action"],
            "guide_basis": list(item["guide_basis"]),
            "evidence": item["evidence"],
        })
    rows.sort(key=lambda row: (SEVERITY_RANK[row["severity"]], row["file"], row["start_line"]))
    return rows


def prepare_session(
    repo_root: Path,
    findings_path: Path,
    session_dir: Path | None = None,
    audit_manifest_path: Path | None = None,
) -> Path:
    repo_root = repo_root.resolve()
    if not repo_root.is_dir():
        raise ReviewError(f"repository root is not a directory: {repo_root}")
    git_ignored.cache_clear()
    supplied = read_json(findings_path)
    if audit_manifest_path is None:
        raise ReviewError("--audit-manifest is required; run review_audit.py before opening the review")
    audit_manifest = read_json(audit_manifest_path.resolve())
    if audit_manifest.get("repo_root") != str(repo_root):
        raise ReviewError("audit manifest repository root does not match --repo-root")
    try:
        current_manifest = build_manifest(audit_manifest.get("scope", []))
    except (OSError, ValueError) as exc:
        raise ReviewError(f"could not rebuild the sealed audit manifest: {exc}") from exc
    if current_manifest.get("manifest_sha256") != audit_manifest.get("manifest_sha256"):
        raise ReviewError("audit manifest is stale or incomplete for the current review scope")
    raw_findings = supplied.get("findings")
    if not isinstance(raw_findings, list):
        raise ReviewError("review input requires a findings array")

    run_id = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(4)
    session_dir = (session_dir or default_session_dir(repo_root, run_id)).resolve()
    seen_ids: set[str] = set()
    findings = [normalize_finding(item, repo_root, seen_ids) for item in raw_findings]
    try:
        gate_findings(findings, audit_manifest, repo_root, rule_packs.load_packs())
    except GateError as exc:
        raise ReviewError(str(exc)) from exc
    coverage = normalize_coverage(supplied.get("coverage"), repo_root, findings)
    try:
        audit = validate_analysis(supplied, audit_manifest, coverage, findings)
    except ValueError as exc:
        raise ReviewError(str(exc)) from exc
    advisories = build_advisories(audit, audit_manifest)
    files = sorted(
        {item["file"] for item in findings}
        | {relative for item in coverage for relative in item["reviewed_files"]}
    )
    file_states = {}
    for relative in files:
        data = contained_file(repo_root, relative).read_bytes()
        digest = sha256_bytes(data)
        file_states[relative] = {"base_sha256": digest, "current_sha256": digest}

    session_dir.mkdir(parents=True, mode=0o700, exist_ok=False)
    coverage_counts = {
        status: sum(item["status"] == status for item in coverage)
        for status in sorted(ALLOWED_COVERAGE_STATUSES)
    }
    review = {
        "schema_version": 4,
        "run_id": run_id,
        "title": supplied.get("title") or "Secure code review",
        "repo_root": str(repo_root),
        "repo_name": repo_root.name,
        "scope": supplied.get("scope", files),
        "languages": sorted(
            {item["language"] for item in findings}
            | {language for item in coverage for language in item["matched_languages"]}
        ),
        "guides": sorted(
            {guide for item in findings for guide in item["guide_names"]}
            | {guide for item in coverage for guide in item["guide_names"]}
        ),
        "created_at": int(time.time()),
        "token": secrets.token_urlsafe(32),
        "file_states": file_states,
        "coverage_summary": {"total": len(coverage), **coverage_counts},
        "coverage": coverage,
        "advisories": advisories,
        "advisory_summary": {
            "total": len(advisories),
            **{
                severity: sum(row["severity"] == severity for row in advisories)
                for severity in sorted(SEVERITY_RANK)
            },
        },
        "audit": audit,
        "findings": findings,
    }
    write_json_atomic(session_dir / "review.json", review)
    return session_dir


def load_session(session_dir: Path) -> dict:
    return read_json(session_dir / "review.json")


def save_session(session_dir: Path, review: dict) -> None:
    write_json_atomic(session_dir / "review.json", review)


def public_review(review: dict) -> dict:
    value = {key: item for key, item in review.items() if key not in {"repo_root", "token"}}
    return value


def locate_patch(text: str, old_text: str, finding_id: str) -> tuple[int, int]:
    first = text.find(old_text)
    if first < 0:
        raise ReviewError(f"finding {finding_id}: original code no longer exists")
    if text.find(old_text, first + 1) >= 0:
        raise ReviewError(f"finding {finding_id}: original code is not unique")
    return first, first + len(old_text)


def atomic_write_bytes(path: Path, data: bytes, mode: int) -> None:
    fd, raw_temp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    temp_path = Path(raw_temp)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(data)
        os.chmod(temp_path, mode)
        os.replace(temp_path, path)
    finally:
        if temp_path.exists():
            temp_path.unlink()


def apply_findings(session_dir: Path, finding_ids: list[str]) -> dict:
    if not finding_ids or not all(isinstance(item, str) for item in finding_ids):
        raise ReviewError("select at least one valid finding id")
    review = load_session(session_dir)
    repo_root = Path(review["repo_root"]).resolve()
    by_id = {item["id"]: item for item in review["findings"]}
    if len(set(finding_ids)) != len(finding_ids):
        raise ReviewError("duplicate finding ids are not allowed")

    selected = []
    for finding_id in finding_ids:
        finding = by_id.get(finding_id)
        if finding is None:
            raise ReviewError(f"unknown finding id: {finding_id}")
        if finding["decision"] == "applied":
            raise ReviewError(f"finding {finding_id} is already applied")
        if not finding.get("apply_supported"):
            raise ReviewError(
                f"finding {finding_id} cannot be applied because "
                f"{finding.get('language', 'this language')} has no configured patch validator"
            )
        if not finding.get("patch"):
            raise ReviewError(f"finding {finding_id} has no directly applicable patch")
        selected.append(finding)

    by_file: dict[str, list[dict]] = {}
    for finding in selected:
        by_file.setdefault(finding["file"], []).append(finding)

    prepared: dict[Path, tuple[bytes, bytes, int]] = {}
    for relative, findings in by_file.items():
        target = contained_file(repo_root, relative)
        original = target.read_bytes()
        expected = review["file_states"][relative]["current_sha256"]
        if sha256_bytes(original) != expected:
            raise ReviewError(f"{relative} changed after the review was prepared")
        try:
            text = original.decode("utf-8")
        except UnicodeError as exc:
            raise ReviewError(f"{relative} is no longer UTF-8 text") from exc

        replacements = []
        for finding in findings:
            patch = finding["patch"]
            start, end = locate_patch(text, patch["old_text"], finding["id"])
            replacements.append((start, end, patch["new_text"], finding["id"]))
        replacements.sort()
        for previous, current in zip(replacements, replacements[1:]):
            if current[0] < previous[1]:
                raise ReviewError(
                    f"overlapping patches: {previous[3]} and {current[3]}"
                )
        updated = text
        for start, end, replacement, _ in reversed(replacements):
            updated = updated[:start] + replacement + updated[end:]
        if all(finding.get("language") == "python" for finding in findings):
            try:
                ast.parse(updated, filename=relative)
            except SyntaxError as exc:
                location = f"line {exc.lineno}" if exc.lineno else "unknown line"
                raise ReviewError(
                    f"combined patches for {relative} do not produce valid Python "
                    f"({location}: {exc.msg})"
                ) from exc
        prepared[target] = (original, updated.encode("utf-8"), target.stat().st_mode)

    written: list[Path] = []
    try:
        for target, (_, updated, mode) in prepared.items():
            atomic_write_bytes(target, updated, mode)
            written.append(target)
    except OSError as exc:
        for target in reversed(written):
            original, _, mode = prepared[target]
            atomic_write_bytes(target, original, mode)
        raise ReviewError(f"patch write failed; restored previous files: {exc}") from exc

    now = int(time.time())
    for finding in selected:
        finding["decision"] = "applied"
        finding["applied_at"] = now
    for relative in by_file:
        target = contained_file(repo_root, relative)
        review["file_states"][relative]["current_sha256"] = sha256_bytes(
            target.read_bytes()
        )
    save_session(session_dir, review)
    return {
        "applied": finding_ids,
        "files": sorted(by_file),
        "review": public_review(review),
    }


class ReviewServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, handler, session_dir: Path):
        super().__init__(address, handler)
        self.session_dir = session_dir
        self.review_lock = threading.Lock()
        self.finished = threading.Event()


class Handler(BaseHTTPRequestHandler):
    server: ReviewServer

    def log_message(self, format, *args):
        return

    def send_json(self, status: int, value: dict) -> None:
        data = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def send_error_json(self, status: int, message: str) -> None:
        self.send_json(status, {"error": message})

    def token_valid(self) -> bool:
        review = load_session(self.server.session_dir)
        supplied = self.headers.get("X-Review-Token", "")
        return secrets.compare_digest(supplied, review["token"])

    def origin_valid(self) -> bool:
        origin = self.headers.get("Origin")
        expected = f"http://127.0.0.1:{self.server.server_port}"
        return origin in {None, expected}

    def read_body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ReviewError("invalid Content-Length") from exc
        if length < 0 or length > MAX_BODY_BYTES:
            raise ReviewError("request body is too large")
        try:
            value = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ReviewError("request body must be valid UTF-8 JSON") from exc
        if not isinstance(value, dict):
            raise ReviewError("request body must be a JSON object")
        return value

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/review":
            if not self.token_valid():
                self.send_error_json(HTTPStatus.UNAUTHORIZED, "invalid review token")
                return
            self.send_json(HTTPStatus.OK, public_review(load_session(self.server.session_dir)))
            return
        assets = {
            "/": "index.html",
            "/index.html": "index.html",
            "/app.js": "app.js",
            "/styles.css": "styles.css",
        }
        filename = assets.get(parsed.path)
        if filename is None:
            self.send_error_json(HTTPStatus.NOT_FOUND, "not found")
            return
        path = ASSET_ROOT / filename
        try:
            data = path.read_bytes()
        except OSError:
            self.send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, "review asset unavailable")
            return
        content_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if not self.origin_valid():
            self.send_error_json(HTTPStatus.FORBIDDEN, "invalid request origin")
            return
        if not self.token_valid():
            self.send_error_json(HTTPStatus.UNAUTHORIZED, "invalid review token")
            return
        try:
            body = self.read_body()
            with self.server.review_lock:
                if parsed.path == "/api/decision":
                    self.handle_decision(body)
                elif parsed.path == "/api/apply":
                    result = apply_findings(self.server.session_dir, body.get("ids", []))
                    self.send_json(HTTPStatus.OK, result)
                elif parsed.path == "/api/finish":
                    review = load_session(self.server.session_dir)
                    self.send_json(HTTPStatus.OK, {"finished": True, "review": public_review(review)})
                    self.server.finished.set()
                else:
                    self.send_error_json(HTTPStatus.NOT_FOUND, "not found")
        except ReviewError as exc:
            self.send_error_json(HTTPStatus.CONFLICT, str(exc))

    def handle_decision(self, body: dict) -> None:
        finding_id = body.get("id")
        decision = body.get("decision")
        comment = body.get("comment", "")
        if decision not in ALLOWED_DECISIONS - {"applied"}:
            raise ReviewError("invalid decision")
        if not isinstance(comment, str) or len(comment) > 10000:
            raise ReviewError("comment must be a string of at most 10000 characters")
        review = load_session(self.server.session_dir)
        finding = next((item for item in review["findings"] if item["id"] == finding_id), None)
        if finding is None:
            raise ReviewError("unknown finding id")
        if finding["decision"] == "applied":
            raise ReviewError("an applied finding cannot be changed")
        if decision == "accepted" and not finding.get("apply_supported"):
            raise ReviewError("this finding has no configured patch validator and cannot be selected")
        finding["decision"] = decision
        finding["comment"] = comment
        save_session(self.server.session_dir, review)
        self.send_json(HTTPStatus.OK, {"review": public_review(review)})


def serve(session_dir: Path, port: int, open_browser: bool) -> dict:
    review = load_session(session_dir)
    server = ReviewServer(("127.0.0.1", port), Handler, session_dir)
    url = f"http://127.0.0.1:{server.server_port}/#{review['token']}"
    print(json.dumps({"status": "ready", "url": url, "session_dir": str(session_dir)}), flush=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    if open_browser:
        webbrowser.open(url)
    try:
        server.finished.wait()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    final_review = load_session(session_dir)
    summary = {
        "status": "finished",
        "session_dir": str(session_dir),
        "decisions": {
            value: sum(1 for item in final_review["findings"] if item["decision"] == value)
            for value in sorted(ALLOWED_DECISIONS)
        },
    }
    print(json.dumps(summary, ensure_ascii=False), flush=True)
    return summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    prepare = subparsers.add_parser("prepare", help="validate findings and create a review session")
    prepare.add_argument("--repo-root", required=True, type=Path)
    prepare.add_argument("--findings", required=True, type=Path)
    prepare.add_argument("--audit-manifest", required=True, type=Path)
    prepare.add_argument("--session-dir", type=Path)

    serve_parser = subparsers.add_parser("serve", help="serve an existing review session")
    serve_parser.add_argument("--session-dir", required=True, type=Path)
    serve_parser.add_argument("--port", type=int, default=0)
    serve_parser.add_argument("--no-open", action="store_true")

    run = subparsers.add_parser("run", help="prepare and serve a review session")
    run.add_argument("--repo-root", required=True, type=Path)
    run.add_argument("--findings", required=True, type=Path)
    run.add_argument("--audit-manifest", required=True, type=Path)
    run.add_argument("--session-dir", type=Path)
    run.add_argument("--port", type=int, default=0)
    run.add_argument("--no-open", action="store_true")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        if args.command == "prepare":
            session_dir = prepare_session(
                args.repo_root, args.findings, args.session_dir, args.audit_manifest
            )
            print(json.dumps({"session_dir": str(session_dir)}))
            return 0
        if args.command == "serve":
            serve(args.session_dir.resolve(), args.port, not args.no_open)
            return 0
        session_dir = prepare_session(
            args.repo_root, args.findings, args.session_dir, args.audit_manifest
        )
        serve(session_dir, args.port, not args.no_open)
        return 0
    except ReviewError as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
