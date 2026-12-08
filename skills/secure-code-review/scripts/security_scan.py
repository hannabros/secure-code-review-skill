#!/usr/bin/env python3
"""Conservative AST-based candidate finder for Python security reviews."""

import argparse
import ast
import hashlib
import json
import re

import rule_packs
from guide_shapes import GuideShapes
from shape_helpers import (
    SQL_SINKS,
    assigned_names,
    comment_candidates,
    contains_untrusted,
    dotted,
    dynamic_string,
    last_segment,
)
from analyzer.walk import analyze_file
from review_scope import language_for_path, reviewable_files

CALL_RULES = {
    "eval": ("HIGH", "code-injection", "dynamic code execution"),
    "exec": ("HIGH", "code-injection", "dynamic code execution"),
    "compile": ("MEDIUM", "code-injection", "dynamic compilation; verify input trust"),
    "os.system": ("HIGH", "os-command-injection", "operating-system command execution"),
    "os.popen": ("HIGH", "os-command-injection", "operating-system command execution"),
    "pickle.load": ("HIGH", "unsafe-deserialization", "unsafe deserialization if data is untrusted"),
    "pickle.loads": ("HIGH", "unsafe-deserialization", "unsafe deserialization if data is untrusted"),
    "marshal.load": ("HIGH", "unsafe-deserialization", "unsafe deserialization if data is untrusted"),
    "marshal.loads": ("HIGH", "unsafe-deserialization", "unsafe deserialization if data is untrusted"),
    "yaml.load": ("MEDIUM", "unsafe-deserialization", "verify SafeLoader is explicitly used"),
    "random.random": ("LOW", "insecure-randomness", "non-cryptographic randomness; check security use"),
    "random.randint": ("LOW", "insecure-randomness", "non-cryptographic randomness; check security use"),
    "tempfile.mktemp": ("MEDIUM", "toctou-race-condition", "race-prone temporary filename creation"),
    "hashlib.md5": ("MEDIUM", "weak-cryptography", "weak hash; determine whether used for a security purpose"),
    "hashlib.sha1": ("MEDIUM", "weak-cryptography", "weak hash; determine whether used for a security purpose"),
    "django.utils.safestring.mark_safe": ("MEDIUM", "cross-site-scripting", "HTML escaping bypass; verify value is trusted or sanitized"),
    "mark_safe": ("MEDIUM", "cross-site-scripting", "HTML escaping bypass; verify value is trusted or sanitized"),
    "render_template_string": ("MEDIUM", "code-injection", "dynamic template construction; trace untrusted input"),
}

# One checker decides which of these two controls an except handler falls under,
# so its verdict on a handler covers both.
JUDGED_TOGETHER = {
    "missing-error-response": "exception-handler",
    "improper-exception-handling": "exception-handler",
}

SENSITIVE_DECORATORS = {
    "csrf.exempt": ("MEDIUM", "cross-site-request-forgery", "CSRF protection exemption; verify endpoint cannot change authenticated state"),
    "csrf_exempt": ("MEDIUM", "cross-site-request-forgery", "CSRF protection exemption; verify endpoint cannot change authenticated state"),
}

SECRET_NAME = re.compile(
    r"(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|client[_-]?secret)",
    re.IGNORECASE,
)
PATH_SINK_METHODS = {
    "open", "read_bytes", "read_text", "write_bytes", "write_text", "unlink",
    "mkdir", "rmdir", "rename", "touch", "chmod", "stat",
}


class Visitor(GuideShapes, ast.NodeVisitor):
    def __init__(self, path):
        self.path = path
        self.items = []
        self.tainted_names = set()
        self.guarded_path_names = set()
        self.dynamic_string_names = set()
        self.scope = ["<module>"]
        self.init_shapes()

    def add(self, node, severity, control_id, message):
        self.items.append(
            (
                node.lineno,
                getattr(node, "end_lineno", node.lineno),
                severity,
                control_id,
                message,
                self.scope[-1],
            )
        )

    def add_secret_literal(self, node, name, value):
        if SECRET_NAME.search(name or "") and isinstance(value, str) and value:
            self.add(
                node,
                "HIGH",
                "hardcoded-sensitive-information",
                f"hardcoded sensitive value assigned to {name}; redact before reporting",
            )

    def visit_Assign(self, node):
        names = {name for target in node.targets for name in assigned_names(target)}
        if contains_untrusted(node.value, self.tainted_names):
            self.tainted_names.update(names)
        if dynamic_string(node.value) and not self.only_escaped(node.value):
            self.dynamic_string_names.update(names)
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            for name in names:
                if len(node.value.value) >= 8:
                    self.add_secret_literal(node, name, node.value.value)
        self.shape_assign(node, names)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if node.value is not None and isinstance(node.target, ast.Name):
            proxy = ast.Assign(targets=[node.target], value=node.value)
            ast.copy_location(proxy, node)
            self.visit_Assign(proxy)

    def visit_If(self, node):
        test = node.test
        for item in ast.walk(test):
            if isinstance(item, ast.Attribute) and item.attr == "parents" and isinstance(item.value, ast.Name):
                self.guarded_path_names.add(item.value.id)
            if isinstance(item, ast.Call) and dotted(item.func).endswith("relative_to"):
                if isinstance(item.func, ast.Attribute) and isinstance(item.func.value, ast.Name):
                    self.guarded_path_names.add(item.func.value.id)
        self.shape_if(node)
        self.generic_visit(node)

    def visit_Call(self, node):
        name = dotted(node.func)
        safe_yaml = name == "yaml.load" and any(
            k.arg == "Loader" and dotted(k.value).endswith("SafeLoader") for k in node.keywords
        )
        if name in CALL_RULES and not safe_yaml:
            self.add(node, *CALL_RULES[name])
        self.shape_call(node, name)
        if name in {"subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_call", "subprocess.check_output"}:
            if any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
                self.add(node, "HIGH", "os-command-injection", "subprocess call with shell=True")
        dynamic_sql = node.args and (
            dynamic_string(node.args[0])
            or (isinstance(node.args[0], ast.Name) and node.args[0].id in self.dynamic_string_names)
        )
        if last_segment(name) in SQL_SINKS and dynamic_sql:
            self.add(node, "HIGH", "sql-injection", "dynamic SQL construction; trace values and parameter binding")
        receiver = node.func.value if isinstance(node.func, ast.Attribute) else None
        receiver_names = {
            item.id for item in ast.walk(receiver) if isinstance(item, ast.Name)
        } if receiver is not None else set()
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in PATH_SINK_METHODS
            and contains_untrusted(receiver, self.tainted_names)
            and not receiver_names.intersection(self.guarded_path_names)
        ):
            self.add(node, "HIGH", "path-traversal-resource-injection", "untrusted value reaches a filesystem path sink")
        if name == "open" and node.args and contains_untrusted(node.args[0], self.tainted_names):
            self.add(node, "HIGH", "path-traversal-resource-injection", "untrusted value reaches open()")
        if name in {"os.path.join", "pathlib.Path", "Path"}:
            path_names = {
                item.id
                for argument in (node.args[1:] if name == "os.path.join" else node.args)
                for item in ast.walk(argument)
                if isinstance(item, ast.Name)
            }
            if any(value.endswith(("_id", "_path", "_name")) for value in path_names):
                self.add(
                    node,
                    "MEDIUM",
                    "path-traversal-resource-injection",
                    "identifier or path-like value becomes a filesystem path component; validate the trust root",
                )
        if name in {"os.getenv", "os.environ.get"} and node.args:
            env_name = node.args[0].value if isinstance(node.args[0], ast.Constant) else ""
            default = node.args[1].value if len(node.args) > 1 and isinstance(node.args[1], ast.Constant) else None
            self.add_secret_literal(node, str(env_name), default)
        for keyword in node.keywords:
            if isinstance(keyword.value, ast.Constant):
                self.add_secret_literal(keyword, keyword.arg or "", keyword.value.value)
        self.generic_visit(node)

    def visit_Dict(self, node):
        for key, value in zip(node.keys, node.values):
            if (
                isinstance(key, ast.Constant)
                and isinstance(key.value, str)
                and isinstance(value, ast.Constant)
            ):
                self.add_secret_literal(value, key.value, value.value)
        self.generic_visit(node)

    def visit_ExceptHandler(self, node):
        if node.type is None:
            self.add(node, "MEDIUM", "improper-exception-handling", "bare except may hide security-relevant failures")
        elif dotted(node.type) in {"Exception", "BaseException"}:
            self.add(node, "LOW", "improper-exception-handling", "broad exception handler requires fail-closed review")
        if not node.body or all(isinstance(item, (ast.Pass, ast.Return)) for item in node.body):
            self.add(node, "MEDIUM", "missing-error-response", "exception handler may silently ignore a failure")
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        for decorator in node.decorator_list:
            name = dotted(decorator.func if isinstance(decorator, ast.Call) else decorator)
            if name in SENSITIVE_DECORATORS:
                self.add(decorator, *SENSITIVE_DECORATORS[name])
        self.scope.append(node.name)
        saved = (self.tainted_names, self.dynamic_string_names, self.guarded_path_names)
        saved_shapes = self.enter_function(node)
        self.tainted_names = set()
        self.dynamic_string_names = set()
        self.guarded_path_names = set()
        self.generic_visit(node)
        self.exit_function(node, saved_shapes)
        self.tainted_names, self.dynamic_string_names, self.guarded_path_names = saved
        self.scope.pop()

    def visit_AsyncFunctionDef(self, node):
        self.visit_FunctionDef(node)


def python_files(paths):
    yield from (path for path in reviewable_files(paths) if language_for_path(path) == "python")


def candidate_id(path, start, end, control_id, message):
    payload = f"{path.resolve()}:{start}:{end}:{control_id}:{message}".encode("utf-8")
    return "PY-" + hashlib.sha256(payload).hexdigest()[:16]


def scan_paths(paths):
    packs = rule_packs.load_packs()
    candidates = []
    parse_errors = []
    functions = {}
    for path in sorted(set(python_files(paths))):
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
        except (OSError, UnicodeError, SyntaxError) as exc:
            parse_errors.append({"file": str(path), "error": str(exc)})
            continue
        visitor = Visitor(path)
        visitor.visit(tree)
        visitor.items.extend(
            (line, line, severity, control_id, message, "<module>")
            for line, severity, control_id, message in comment_candidates(source)
        )
        analysis = analyze_file(path, packs)
        # A line the analyzer already judged (any verdict, false_positive included)
        # needs no second, unjudged candidate from the shape layer.
        judged = {
            (JUDGED_TOGETHER.get(item.rule_id, item.rule_id), line)
            for item in [*analysis.evidence, *analysis.syntactic]
            for line in (item.source_line, item.sink_line)
        }
        for start, end, severity, control_id, message, symbol in visitor.items:
            family = JUDGED_TOGETHER.get(control_id, control_id)
            if any((family, line) in judged for line in range(start, end + 1)):
                continue
            candidates.append(
                {
                    "id": candidate_id(path, start, end, control_id, message),
                    "file": str(path),
                    "start_line": start,
                    "end_line": end,
                    "severity": severity.lower(),
                    "control_id": control_id,
                    "kind": "python-ast",
                    "symbol": symbol,
                    "message": message,
                }
            )
        functions[str(path)] = analysis.functions
        # Syntactic false_positive hits are already explained (fail-closed handler,
        # guarded path, placeholder secret); they feed sast_triage, not the ledger.
        explained = [item for item in analysis.syntactic if item.verdict_hint != "false_positive"]
        for kind, items in (("python-analyzer", analysis.evidence), ("python-syntactic", explained)):
            for item in items:
                message = (
                    f"{item.sink_desc}; source: {item.source_desc} (line {item.source_line})"
                )
                candidates.append(
                    {
                        "id": candidate_id(path, item.sink_line, item.sink_line, item.rule_id, message),
                        "file": str(path),
                        "start_line": item.sink_line,
                        "end_line": item.sink_line,
                        "severity": item.severity,
                        "verdict_hint": item.verdict_hint,
                        "control_id": item.rule_id,
                        "kind": kind,
                        "symbol": item.function,
                        "message": message,
                        "evidence": item.to_dict(),
                    }
                )
    unique = {item["id"]: item for item in candidates}
    return {
        "schema_version": 1,
        "scanner": "secure-code-review-python-ast",
        "candidates": sorted(unique.values(), key=lambda item: (item["file"], item["start_line"], item["id"])),
        "parse_errors": parse_errors,
        "functions": functions,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", help="Python files or directories")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args()
    result = scan_paths(args.paths)
    if args.format == "json":
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 1 if result["candidates"] or result["parse_errors"] else 0
    for error in result["parse_errors"]:
        print(f"{error['file']}:0: REVIEW: could not parse: {error['error']}")
    for item in result["candidates"]:
        span = str(item["start_line"]) if item["start_line"] == item["end_line"] else f"{item['start_line']}-{item['end_line']}"
        print(
            f"{item['file']}:{span}: {item['severity'].upper()} "
            f"[{item['control_id']}]: {item['message']} ({item['id']})"
        )
    count = len(result["candidates"])
    print(f"Candidates: {count}")
    return 1 if count else 0


if __name__ == "__main__":
    raise SystemExit(main())
