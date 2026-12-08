#!/usr/bin/env python3
"""Build and validate a single-pass, 49-control secure-review audit manifest."""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import os
import re
from pathlib import Path

import rule_packs as rule_packs_module
from review_plan import build_plan
from review_scope import git_root, language_for_path, reviewable_files
from security_scan import scan_paths


VERSION = 1
PROBE_HOT_FILE_LIMIT = 10

# Four-tier verdict. `advisory` is a guide violation with no demonstrated
# exploitable path: it carries no finding and is never patched.
DISPOSITION_STATUSES = {"confirmed", "advisory", "false_positive", "needs_review"}
CHECK_STATUSES = {"passed", "found", "advisory", "needs_review"}
SEVERITIES = {"critical", "high", "medium", "low"}

SKILL_ROOT = Path(__file__).resolve().parents[1]
ROUTING = json.loads(
    (SKILL_ROOT / "references" / "control-routing.json").read_text(encoding="utf-8")
)

# These are broad discovery probes, not vulnerability verdicts. They run in one
# combined regular-expression pass per text file; Python AST candidates are then
# merged into the same ledger.
PROBE_PATTERNS = {
    "sql-injection": [r"\b(?:execute|executemany|raw|query)\s*\(", r"\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b"],
    "code-injection": [r"\b(?:eval|exec|compile)\s*\(", r"(?:import_module|__import__|render_template_string)\s*\("],
    "path-traversal-resource-injection": [r"\b(?:open|FileResponse|send_file|read_text|read_bytes|write_text|write_bytes|unlink|remove|makedirs?)\s*\(", r"(?:os\.path\.join|Path)\s*\("],
    "cross-site-scripting": [r"(?:innerHTML|outerHTML|dangerouslySetInnerHTML|v-html|mark_safe|safe\b|autoescape\s+false)"],
    "os-command-injection": [r"(?:os\.(?:system|popen)|subprocess\.(?:run|call|Popen)|Runtime\.getRuntime|ProcessBuilder)\s*\(", r"shell\s*=\s*True"],
    "dangerous-file-upload": [r"(?:UploadFile|multipart|request\.files|save\s*\(|write\s*\()", r"(?:filename|content_type|extension|mimetype)"],
    "untrusted-url-redirect": [r"\b(?:redirect|RedirectResponse|sendRedirect|location\.href)\s*\("],
    "xml-external-entity": [r"(?:XMLParser|DocumentBuilderFactory|SAXParser|lxml|ElementTree|xmltodict|DOCTYPE|resolve_entities)"],
    "xml-injection": [r"(?:XML|xml|Element|SubElement|createElement|createTextNode).*(?:format|concat|\+|f[\"'])"],
    "ldap-injection": [r"(?:ldap|LDAP|search_s|search_ext|DirContext|LdapTemplate)"],
    "cross-site-request-forgery": [r"(?:csrf_exempt|disable.*csrf|SameSite|Origin|Referer|CSRF)"],
    "server-side-request-forgery": [r"(?:requests|httpx|urllib|aiohttp|fetch|axios|HttpClient|URL)\b.*(?:get|post|request|open|connect)"],
    "http-response-splitting": [r"(?:headers?|setHeader|addHeader|Response|redirect).*(?:request|params?|query|input)"],
    "integer-overflow": [r"(?:atoi|strtol|parseInt|int\s*\(|uint\d+|size_t|length|capacity|allocate)"],
    "improper-security-input": [r"(?:role|admin|is_admin|permission|price|owner|tenant|project_id|user_id).*(?:request|header|cookie|param|body|query)"],
    "memory-buffer-overflow": [r"(?:strcpy|strcat|sprintf|gets|memcpy|memmove|unsafe\s*\{|malloc|calloc|realloc)"],
    "format-string-injection": [r"(?:printf|sprintf|fprintf|syslog)\s*\([^\"']", r"format\s*\([^,)]*request"],
    "missing-authentication": [r"(?:route|router|app)\.(?:get|post|put|patch|delete)|@(Get|Post|Put|Patch|Delete)Mapping", r"(?:login|auth|session|current_user|principal|Depends)"],
    "improper-authorization": [r"(?:authorize|permission|role|owner|tenant|employee_id|project_id|user_id|can_|has_access)"],
    "incorrect-resource-permission": [r"(?:chmod|umask|setReadable|setWritable|FileMode|0o?777|0o?666|WORLD_[A-Z_]+)"],
    "weak-cryptography": [r"(?:md5|sha1|DES|3DES|RC4|ARC4|Blowfish|ECB)"],
    "unencrypted-sensitive-information": [r"(?:password|passwd|secret|token|api[_-]?key|private[_-]?key).*(?:log|print|write|save|store|response)"],
    "hardcoded-sensitive-information": [r"(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|client[_-]?secret)\s*[:=]", r"\b[A-Z][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD)\s*=", r"(?:getenv|environ\.get)\s*\(\s*[\"'][^\"']*(?:KEY|SECRET|TOKEN|PASSWORD)[^\"']*[\"']"],
    "insufficient-key-length": [r"(?:key_size|keySize|generateKey|RSA\.generate|DSA\.generate|EC\.generate).*(?:512|768|1024|128)"],
    "insecure-randomness": [r"(?:\brandom\.|Math\.random|java\.util\.Random|rand\s*\(|srand\s*\()"],
    "weak-password-policy": [r"(?:password|passwd).*(?:min_length|minLength|length|regex|pattern|validate|policy)"],
    "improper-signature-verification": [r"(?:verify|verify_signature|verifySignature|jwt\.decode|decode\s*\().*(?:signature|algorithm|algorithms|key)"],
    "improper-certificate-validation": [r"(?:verify\s*=\s*False|CERT_NONE|check_hostname\s*=\s*False|TrustAll|HostnameVerifier|InsecureSkipVerify)"],
    "cookie-information-exposure": [r"(?:set_cookie|Set-Cookie|Cookie\s*\(|ResponseCookie).*(?:secure|httponly|samesite|httpOnly|sameSite)?"],
    "sensitive-information-in-comments": [r"(?:#|//|/\*|<!--).*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|credential)"],
    "unsalted-password-hash": [r"(?:md5|sha1|sha256|sha512)\s*\(.*(?:password|passwd)"],
    "code-download-without-integrity": [r"(?:curl|wget|download|requests\.get|httpx\.get|fetch)\b", r"(?:exec|spawn|subprocess|system|import|load_module)\b"],
    "missing-authentication-attempt-limit": [r"(?:login|authenticate|sign[_-]?in|verify_password|failed_attempt|rate.?limit|lockout|throttle)"],
    "toctou-race-condition": [r"(?:exists|access|isfile|stat)\s*\(.*\n?.*(?:open|remove|rename|unlink)\s*\("],
    "unbounded-loop-or-recursion": [r"while\s+(?:True|1)\b|for\s*\(\s*;;\s*\)|(?:retry|retries|attempt).*(?:while|for)"],
    "error-message-information-exposure": [r"(?:detail|message|error|response|yield).*(?:str\s*\(|\.message|stack|traceback|exc_info|exception)"],
    "missing-error-response": [r"except[^:]*:\s*(?:#.*\n\s*)?(?:pass|return\s*(?:None|True|False|\{\}|\[\])?)\b", r"catch\s*\([^)]*\)\s*\{\s*\}"],
    "improper-exception-handling": [r"except\s*(?:Exception|BaseException)?[^:]*:", r"catch\s*\([^)]*(?:Exception|Throwable|Error)[^)]*\)"],
    "null-pointer-dereference": [r"(?:\.get|\.find|\.first|one_or_none|findById)\s*\(", r"(?:None|null|nil|undefined)"],
    "improper-resource-release": [r"(?:open|connect|socket|lock|acquire|begin|createStatement)\s*\("],
    "use-after-free": [r"\bfree\s*\(|\bdelete\s+|drop\s*\("],
    "uninitialized-variable": [r"\b(?:char|short|int|long|float|double|bool|size_t|void\s*\*)\s+\w+\s*;"],
    "unsafe-deserialization": [r"(?:pickle|marshal|yaml\.load|ObjectInputStream|readObject|BinaryFormatter|unserialize|gob\.Decoder)"],
    "cross-session-data-exposure": [r"(?:global|static|singleton|cache|memo).*(?:user|session|tenant|request|response|token)"],
    "debug-code-left-in-production": [r"(?:debug\s*=\s*True|DEBUG\s*=\s*true|debugger;|pdb\.set_trace|breakpoint\s*\(|console\.log|print\s*\()"],
    "mutable-private-data-returned": [r"return\s+(?:this\.|self\.)?_[A-Za-z]\w*\s*;?"],
    "public-mutable-data-stored": [r"(?:this\.|self\.)?_[A-Za-z]\w*\s*=\s*[A-Za-z]\w*\s*;?"],
    "dns-dependent-security-decision": [r"(?:gethostbyname|getaddrinfo|getHostByName|reverse_dns|lookupHost|InetAddress).*(?:allow|deny|trust|auth|role|permission)"],
    "vulnerable-api-use": [r"(?:gets|strcpy|strcat|sprintf|mktemp|tempnam|eval|exec|pickle\.loads?|yaml\.load|shell\s*=\s*True)"],
}


def canonical_hash(value) -> str:
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def file_set_hash(files) -> str:
    return canonical_hash([{"path": item["path"], "sha256": item["sha256"]} for item in files])


def _repo_root(paths) -> Path:
    roots = {git_root(Path(raw).resolve()) for raw in paths}
    roots.discard(None)
    if len(roots) == 1:
        return roots.pop()
    if len(roots) > 1:
        raise ValueError("audit scope must belong to one Git worktree")
    resolved = [Path(raw).resolve() for raw in paths]
    if len(resolved) == 1:
        return resolved[0] if resolved[0].is_dir() else resolved[0].parent
    common = Path(os.path.commonpath([str(value) for value in resolved]))
    return common if common.is_dir() else common.parent


def _function_for_line(spans, line):
    """Innermost function span covering `line`; None means module scope."""
    best = None
    for span in spans or []:
        if span["qualname"] == "<module>":
            continue
        if span["start_line"] <= line <= span["end_line"]:
            if best is None or span["start_line"] >= best["start_line"]:
                best = span
    return best


def _hot_files(probe_statistics, control_id) -> list[str]:
    """Files with the most probe hits for a control: where the manual check starts."""
    hits: dict[str, int] = {}
    for item in probe_statistics:
        if item["control_id"] == control_id:
            hits[item["file"]] = hits.get(item["file"], 0) + item["match_count"]
    return sorted(hits, key=lambda path: (-hits[path], path))[:PROBE_HOT_FILE_LIMIT]


def _auto_dispositions(manifest: dict) -> list[dict]:
    """Advisories the analyzer already decided, prefilled so nobody restates them.

    Each row is marked `auto`; the reviewer overrides it when the code says
    otherwise. Confirmed and needs_review hints are left for the reviewer.
    """
    packs = rule_packs_module.load_packs()
    guide_names = {guide["id"]: guide["name"] for guide in ROUTING["guides"]}
    rows = []
    for candidate in manifest["candidates"]:
        evidence = candidate.get("evidence") or {}
        if evidence.get("verdict_hint") != "advisory":
            continue
        pack = packs[candidate["control_id"]]
        rows.append({
            "candidate_id": candidate["id"],
            "status": "advisory",
            "severity": evidence["severity"],
            "evidence": f"{candidate['file']}:{candidate['start_line']} {evidence.get('unguarded_path') or candidate['message']}",
            "advisory_action": pack["remediation"],
            "guide_basis": [f"{guide_names[basis['guide_id']]} · {basis['control']}" for basis in pack["guide_basis"]],
            "finding_ids": [],
            "auto": True,
        })
    return rows


def _combined_probe():
    groups = []
    metadata = {}
    index = 0
    for control_id, patterns in PROBE_PATTERNS.items():
        for pattern in patterns:
            group = f"P{index}"
            groups.append(f"(?P<{group}>{pattern})")
            metadata[group] = (control_id, f"{control_id}:regex:{index}", pattern)
            index += 1
    return re.compile("|".join(groups), re.IGNORECASE | re.MULTILINE), metadata


def build_manifest(paths) -> dict:
    repo_root = _repo_root(paths).resolve()
    plan = build_plan(paths)
    files = []
    text_by_path = {}
    scope_gaps = []
    for path in reviewable_files(paths):
        data = path.read_bytes()
        try:
            relative = path.resolve().relative_to(repo_root).as_posix()
        except ValueError as exc:
            raise ValueError(f"review file leaves repository root: {path}") from exc
        entry = {
            "path": relative,
            "language": language_for_path(path),
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
            "lines": data.count(b"\n") + (1 if data and not data.endswith(b"\n") else 0),
        }
        try:
            text = data.decode("utf-8")
            if "\x00" in text:
                raise UnicodeError("NUL byte")
            entry["scan_status"] = "indexed"
            text_by_path[relative] = text
        except UnicodeError as exc:
            entry["scan_status"] = "scope_gap"
            gap_id = "GAP-" + hashlib.sha256(f"{relative}:{entry['sha256']}".encode()).hexdigest()[:16]
            scope_gaps.append({"id": gap_id, "file": relative, "reason": f"not UTF-8 text: {exc}"})
        files.append(entry)
    files.sort(key=lambda item: item["path"])
    inventory_sha256 = file_set_hash(files)

    def line_ranges(values):
        ranges = []
        for value in sorted(values):
            if ranges and value == ranges[-1][1] + 1:
                ranges[-1][1] = value
            else:
                ranges.append([value, value])
        return ranges

    # The Python analyzer runs first: its function spans scope the probe groups
    # and its proven evidence decides which probe groups still need a human.
    packs = rule_packs_module.load_packs()
    pack_meta = rule_packs_module.pack_set(packs)
    packed_controls_by_language = {}
    for rule_id, pack in packs.items():
        for language in pack["applies_to"]["languages"]:
            packed_controls_by_language.setdefault(language, set()).add(rule_id)

    python_result = scan_paths(paths)
    function_spans = {}
    for absolute, spans in python_result.get("functions", {}).items():
        relative = Path(absolute).resolve().relative_to(repo_root).as_posix()
        function_spans[relative] = spans
    parse_failed_files = {
        Path(error["file"]).resolve().relative_to(repo_root).as_posix()
        for error in python_result["parse_errors"]
    }

    probe, probe_metadata = _combined_probe()
    candidates = []
    applicable_control_ids = {
        item["control_id"] for item in plan["coverage"] if item["status"] == "pending"
    }
    regex_surfaces = {}
    for relative, source in text_by_path.items():
        newlines = [index for index, value in enumerate(source) if value == "\n"]
        language = next(item["language"] for item in files if item["path"] == relative)
        for match in probe.finditer(source):
            group = match.lastgroup
            control_id, probe_id, pattern = probe_metadata[group]
            if control_id not in applicable_control_ids:
                continue
            line = bisect.bisect_right(newlines, match.start()) + 1
            message = match.group(0).strip().replace("\n", " ")[:160]
            span = None
            symbol = ""
            if language == "python" and relative in function_spans:
                span = _function_for_line(function_spans[relative], line)
                symbol = span["qualname"] if span else "<module>"
            surface = regex_surfaces.setdefault(
                (control_id, relative, symbol),
                {
                    "control_id": control_id,
                    "file": relative,
                    "language": language,
                    "symbol": symbol,
                    "span": span,
                    "lines": set(),
                    "probe_ids": set(),
                    "patterns": set(),
                    "samples": [],
                    "match_count": 0,
                },
            )
            surface["match_count"] += 1
            surface["lines"].add(line)
            surface["probe_ids"].add(probe_id)
            surface["patterns"].add(pattern)
            if len(surface["samples"]) < 8 and message not in surface["samples"]:
                surface["samples"].append(message)

    probe_statistics = []
    for (control_id, relative, symbol), surface in sorted(regex_surfaces.items()):
        ranges = line_ranges(surface["lines"])
        language = surface["language"]
        packed = control_id in packed_controls_by_language.get(language, set())
        analyzed = language == "python" and relative not in parse_failed_files
        # Regex hits are discovery statistics, never candidates: a checker either
        # interpreted the scope already, or the hits only point the per-control
        # manual check at the files worth reading first.
        probe_statistics.append({
            "control_id": control_id,
            "file": relative,
            "symbol": symbol,
            "match_count": surface["match_count"],
            "line_ranges": ranges,
            "probe_ids": sorted(surface["probe_ids"]),
            "explained_by": "python-analyzer" if packed and analyzed else None,
        })

    ast_surfaces = {}
    for item in python_result["candidates"]:
        path = Path(item["file"]).resolve()
        relative = path.relative_to(repo_root).as_posix()
        if item["kind"] in ("python-analyzer", "python-syntactic"):
            raw_id = f"{relative}:{item['control_id']}:{item['start_line']}:{item['message']}"
            candidates.append({
                "id": ("EV-" if item["kind"] == "python-analyzer" else "SX-") + hashlib.sha256(raw_id.encode()).hexdigest()[:16],
                "control_id": item["control_id"],
                "file": relative,
                "start_line": item["start_line"],
                "end_line": item["end_line"],
                "language": "python",
                "kind": item["kind"],
                "symbol": item["symbol"],
                "message": item["message"],
                "severities": [item["severity"]],
                "evidence": item["evidence"],
            })
            continue
        key = (item["control_id"], relative, item.get("symbol", "<module>"))
        surface = ast_surfaces.setdefault(
            key,
            {
                "control_id": item["control_id"],
                "file": relative,
                "language": "python",
                "symbol": item.get("symbol", "<module>"),
                "lines": set(),
                "member_ids": [],
                "messages": [],
                "severities": set(),
            },
        )
        surface["lines"].update(range(item["start_line"], item["end_line"] + 1))
        surface["member_ids"].append(item["id"])
        if item["message"] not in surface["messages"]:
            surface["messages"].append(item["message"])
        surface["severities"].add(item["severity"])
    for (control_id, relative, symbol), surface in sorted(ast_surfaces.items()):
        ranges = line_ranges(surface["lines"])
        raw_id = f"{relative}:{control_id}:{symbol}:{ranges}:{sorted(surface['member_ids'])}"
        candidates.append({
            "id": "AST-" + hashlib.sha256(raw_id.encode()).hexdigest()[:16],
            "control_id": control_id,
            "file": relative,
            "start_line": ranges[0][0],
            "end_line": ranges[0][1],
            "language": "python",
            "kind": "python-ast-surface",
            "symbol": symbol,
            "member_ids": sorted(surface["member_ids"]),
            "line_ranges": ranges,
            "messages": surface["messages"],
            "severities": sorted(surface["severities"]),
            "message": f"{len(surface['member_ids'])} Python AST candidates in {symbol}",
        })
    for error in python_result["parse_errors"]:
        path = Path(error["file"]).resolve()
        relative = path.relative_to(repo_root).as_posix()
        gap_id = "GAP-" + hashlib.sha256(f"python-parse:{relative}:{error['error']}".encode()).hexdigest()[:16]
        scope_gaps.append({"id": gap_id, "file": relative, "reason": f"Python AST parse failed: {error['error']}"})

    candidates = sorted(
        {item["id"]: item for item in candidates}.values(),
        key=lambda item: (item["control_id"], item["file"], item["start_line"], item["id"]),
    )
    coverage_by_id = {item["control_id"]: item for item in plan["coverage"]}
    controls = []
    for control in ROUTING["controls"]:
        coverage = coverage_by_id[control["id"]]
        applicable = coverage["status"] == "pending"
        languages = set(coverage["matched_languages"])
        applicable_files = [
            item for item in files
            if applicable and (control["applicability"] == "common" or item["language"] in languages)
        ]
        control_candidates = [item["id"] for item in candidates if item["control_id"] == control["id"]]
        controls.append({
            "control_id": control["id"],
            "category": control["category"],
            "title": control["title"],
            "applicable": applicable,
            "applicable_file_count": len(applicable_files),
            "applicable_files_sha256": file_set_hash(applicable_files),
            "candidate_ids": control_candidates,
            "manual_check_id": f"CHECK-{control['id']}",
            "manual_instruction": (
                f"Trace every plausible source, security boundary, protection and sink for {control['title']} "
                "across the sealed applicable file set; disposition all indexed candidates and record residual uncertainty."
            ),
            "probe_patterns": PROBE_PATTERNS.get(control["id"], []),
            "probe_hot_files": _hot_files(probe_statistics, control["id"]),
        })

    manifest = {
        "schema_version": VERSION,
        "generator": "secure-code-review-audit",
        "repo_root": str(repo_root),
        "scope": [str(Path(raw).resolve()) for raw in paths],
        "inventory_sha256": inventory_sha256,
        "rule_packs": pack_meta,
        "files": files,
        "scope_gaps": sorted({item["id"]: item for item in scope_gaps}.values(), key=lambda item: item["id"]),
        "controls": controls,
        "candidates": candidates,
        "probe_statistics": sorted(
            probe_statistics,
            key=lambda item: (item["control_id"], item["file"], item["symbol"]),
        ),
        "stats": {
            "files": len(files),
            "lines": sum(item["lines"] for item in files),
            "bytes": sum(item["bytes"] for item in files),
            "candidates": len(candidates),
            "probe_statistics": len(probe_statistics),
            "manual_checks": sum(item["applicable"] for item in controls),
            "scope_gaps": len(scope_gaps),
        },
    }
    manifest["manifest_sha256"] = canonical_hash(manifest)
    return manifest


def build_template(manifest: dict, plan: dict) -> dict:
    controls = {item["control_id"]: item for item in manifest["controls"]}
    candidate_controls = {item["id"]: item["control_id"] for item in manifest["candidates"]}
    auto = _auto_dispositions(manifest)
    auto_by_control: dict[str, int] = {}
    for row in auto:
        control_id = candidate_controls[row["candidate_id"]]
        auto_by_control[control_id] = auto_by_control.get(control_id, 0) + 1
    coverage = []
    for item in plan["coverage"]:
        copied = dict(item)
        control = controls[item["control_id"]]
        copied["reviewed_scope_sha256"] = control["applicable_files_sha256"]
        copied["candidate_ids"] = control["candidate_ids"]
        copied["manual_check_ids"] = [control["manual_check_id"]] if control["applicable"] else []
        copied["advisory_count"] = auto_by_control.get(item["control_id"], 0)
        coverage.append(copied)
    return {
        "title": "Secure code review",
        "scope": manifest["scope"],
        "analysis": {
            "manifest_sha256": manifest["manifest_sha256"],
            "inventory_sha256": manifest["inventory_sha256"],
            "candidate_dispositions": auto,
            "manual_check_dispositions": [],
            "scope_gap_dispositions": [],
        },
        "coverage": coverage,
        "findings": [],
    }


def _validate_advisory(item: dict, label: str) -> None:
    action = item.get("advisory_action")
    if not isinstance(action, str) or len(action.strip()) < 10:
        raise ValueError(f"{label}: advisory_action of at least 10 characters is required")
    basis = item.get("guide_basis")
    if not isinstance(basis, list) or not basis or not all(
        isinstance(value, str) and value.strip() for value in basis
    ):
        raise ValueError(f"{label}: guide_basis must be a non-empty string array")


def validate_analysis(supplied: dict, manifest: dict, coverage: list[dict], findings: list[dict]) -> dict:
    analysis = supplied.get("analysis")
    if not isinstance(analysis, dict):
        raise ValueError("review input requires analysis from review_audit.py")
    if analysis.get("manifest_sha256") != manifest["manifest_sha256"]:
        raise ValueError("analysis manifest hash does not match the sealed audit manifest")
    if analysis.get("inventory_sha256") != manifest["inventory_sha256"]:
        raise ValueError("analysis inventory hash does not match the sealed file inventory")

    finding_by_id = {item["id"]: item for item in findings}
    coverage_by_id = {item["control_id"]: item for item in coverage}
    candidate_by_id = {item["id"]: item for item in manifest["candidates"]}
    dispositions = analysis.get("candidate_dispositions")
    if not isinstance(dispositions, list):
        raise ValueError("analysis.candidate_dispositions must be an array")
    disposition_by_id = {}
    advisory_by_control: dict[str, int] = {}
    for item in dispositions:
        if not isinstance(item, dict) or item.get("candidate_id") not in candidate_by_id:
            raise ValueError("candidate disposition references an unknown candidate")
        candidate_id = item["candidate_id"]
        if candidate_id in disposition_by_id:
            raise ValueError(f"duplicate candidate disposition: {candidate_id}")
        status = item.get("status")
        if status not in DISPOSITION_STATUSES:
            raise ValueError(f"candidate {candidate_id}: invalid disposition status")
        if item.get("severity") not in SEVERITIES:
            raise ValueError(
                f"candidate {candidate_id}: severity must be one of {sorted(SEVERITIES)}"
            )
        evidence = item.get("evidence")
        if not isinstance(evidence, str) or len(evidence.strip()) < 20:
            raise ValueError(f"candidate {candidate_id}: concrete evidence of at least 20 characters is required")
        candidate_control = candidate_by_id[candidate_id]["control_id"]
        if status == "advisory":
            _validate_advisory(item, f"candidate {candidate_id}")
            advisory_by_control[candidate_control] = advisory_by_control.get(candidate_control, 0) + 1
        finding_ids = item.get("finding_ids", [])
        if not isinstance(finding_ids, list) or any(value not in finding_by_id for value in finding_ids):
            raise ValueError(f"candidate {candidate_id}: invalid finding_ids")
        if status == "confirmed" and not finding_ids:
            raise ValueError(f"candidate {candidate_id}: confirmed requires a finding")
        if status != "confirmed" and finding_ids:
            raise ValueError(f"candidate {candidate_id}: only confirmed may link findings")
        if status == "confirmed" and any(
            candidate_control not in {basis["control_id"] for basis in finding_by_id[value]["bases"]}
            for value in finding_ids
        ):
            raise ValueError(
                f"candidate {candidate_id}: linked findings must use control {candidate_control}"
            )
        disposition_by_id[candidate_id] = item
    missing_candidates = sorted(set(candidate_by_id) - set(disposition_by_id))
    if missing_candidates:
        raise ValueError(f"undispositioned audit candidates remain: {missing_candidates[:10]}")

    check_by_id = {
        item["manual_check_id"]: item for item in manifest["controls"] if item["applicable"]
    }
    checks = analysis.get("manual_check_dispositions")
    if not isinstance(checks, list):
        raise ValueError("analysis.manual_check_dispositions must be an array")
    check_dispositions = {}
    for item in checks:
        if not isinstance(item, dict) or item.get("check_id") not in check_by_id:
            raise ValueError("manual check disposition references an unknown check")
        check_id = item["check_id"]
        if check_id in check_dispositions:
            raise ValueError(f"duplicate manual check disposition: {check_id}")
        status = item.get("status")
        if status not in CHECK_STATUSES:
            raise ValueError(f"manual check {check_id}: invalid status")
        if item.get("severity") not in SEVERITIES:
            raise ValueError(
                f"manual check {check_id}: severity must be one of {sorted(SEVERITIES)}"
            )
        if status == "advisory":
            _validate_advisory(item, f"manual check {check_id}")
            control_id = check_by_id[check_id]["control_id"]
            advisory_by_control[control_id] = advisory_by_control.get(control_id, 0) + 1
        if item.get("reviewed_scope_sha256") != check_by_id[check_id]["applicable_files_sha256"]:
            raise ValueError(f"manual check {check_id}: reviewed scope is incomplete or stale")
        evidence = item.get("evidence")
        traces = item.get("traces")
        if not isinstance(evidence, str) or len(evidence.strip()) < 20:
            raise ValueError(f"manual check {check_id}: concrete evidence is required")
        if not isinstance(traces, list) or not traces or not all(isinstance(value, str) and len(value.strip()) >= 10 for value in traces):
            raise ValueError(f"manual check {check_id}: at least one concrete source/sink or search trace is required")
        finding_ids = item.get("finding_ids", [])
        if not isinstance(finding_ids, list) or any(value not in finding_by_id for value in finding_ids):
            raise ValueError(f"manual check {check_id}: invalid finding_ids")
        if status == "found" and not finding_ids:
            raise ValueError(f"manual check {check_id}: found requires a finding")
        if status != "found" and finding_ids:
            raise ValueError(f"manual check {check_id}: only found may link findings")
        check_control = check_by_id[check_id]["control_id"]
        if status == "found" and any(
            check_control not in {basis["control_id"] for basis in finding_by_id[value]["bases"]}
            for value in finding_ids
        ):
            raise ValueError(
                f"manual check {check_id}: linked findings must use control {check_control}"
            )
        check_dispositions[check_id] = item
    missing_checks = sorted(set(check_by_id) - set(check_dispositions))
    if missing_checks:
        raise ValueError(f"unfinished manual control checks remain: {missing_checks[:10]}")

    gaps = {item["id"]: item for item in manifest["scope_gaps"]}
    gap_dispositions = analysis.get("scope_gap_dispositions")
    if not isinstance(gap_dispositions, list):
        raise ValueError("analysis.scope_gap_dispositions must be an array")
    seen_gaps = set()
    for item in gap_dispositions:
        if not isinstance(item, dict) or item.get("gap_id") not in gaps:
            raise ValueError("scope gap disposition references an unknown gap")
        if item["gap_id"] in seen_gaps:
            raise ValueError(f"duplicate scope gap disposition: {item['gap_id']}")
        if item.get("status") not in {"reviewed", "needs_review"}:
            raise ValueError(f"scope gap {item['gap_id']}: invalid status")
        if not isinstance(item.get("evidence"), str) or len(item["evidence"].strip()) < 20:
            raise ValueError(f"scope gap {item['gap_id']}: evidence is required")
        seen_gaps.add(item["gap_id"])
    if set(gaps) != seen_gaps:
        raise ValueError(f"undispositioned scope gaps remain: {sorted(set(gaps) - seen_gaps)}")

    touched_by_control: dict[str, set[str]] = {}
    for item in [*manifest["candidates"], *manifest.get("probe_statistics", [])]:
        if item.get("file"):
            touched_by_control.setdefault(item["control_id"], set()).add(item["file"])

    for control in manifest["controls"]:
        coverage_item = coverage_by_id[control["control_id"]]
        if coverage_item.get("reviewed_scope_sha256") != control["applicable_files_sha256"]:
            raise ValueError(f"coverage {control['control_id']}: sealed reviewed scope hash is missing or stale")
        if set(coverage_item.get("candidate_ids", [])) != set(control["candidate_ids"]):
            raise ValueError(f"coverage {control['control_id']}: candidate ledger is incomplete")
        expected_checks = [control["manual_check_id"]] if control["applicable"] else []
        if coverage_item.get("manual_check_ids", []) != expected_checks:
            raise ValueError(f"coverage {control['control_id']}: manual check ledger is incomplete")
        expected_advisories = advisory_by_control.get(control["control_id"], 0)
        if coverage_item.get("advisory_count") != expected_advisories:
            raise ValueError(
                f"coverage {control['control_id']}: advisory_count must be {expected_advisories}"
            )
        if not control["applicable"]:
            if coverage_item["status"] != "not_applicable":
                raise ValueError(f"coverage {control['control_id']}: non-applicable control must remain not_applicable")
            continue
        candidate_states = [disposition_by_id[value]["status"] for value in control["candidate_ids"]]
        check_state = check_dispositions[control["manual_check_id"]]["status"]
        has_found = "confirmed" in candidate_states or check_state == "found"
        has_review = "needs_review" in candidate_states or check_state == "needs_review"
        expected_status = "found" if has_found else "needs_review" if has_review else "not_found"
        if coverage_item["status"] != expected_status:
            raise ValueError(
                f"coverage {control['control_id']}: status {coverage_item['status']} does not match audit result {expected_status}"
            )
        # A control cannot be closed as not_found without reading every file where
        # its probes or analyzer hit; an empty scanner result is not a review.
        skipped = sorted(
            touched_by_control.get(control["control_id"], set()) - set(coverage_item.get("reviewed_files", []))
        )
        if expected_status == "not_found" and skipped:
            raise ValueError(
                f"coverage {control['control_id']}: not_found requires reviewed_files to include "
                f"every file the control touched; missing {skipped[:10]}"
            )

    return {
        "manifest_sha256": manifest["manifest_sha256"],
        "inventory_sha256": manifest["inventory_sha256"],
        "stats": manifest["stats"],
        "candidate_dispositions": dispositions,
        "manual_check_dispositions": checks,
        "scope_gap_dispositions": gap_dispositions,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", help="files or directories to audit")
    parser.add_argument("--output", type=Path, required=True, help="audit manifest JSON")
    parser.add_argument("--template", type=Path, help="optional review input template JSON")
    args = parser.parse_args()
    manifest = build_manifest(args.paths)
    args.output.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if args.template:
        plan = build_plan(args.paths)
        template = build_template(manifest, plan)
        args.template.write_text(json.dumps(template, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"manifest": str(args.output), "template": str(args.template) if args.template else None, **manifest["stats"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
