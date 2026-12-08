"""Exception-handling checker: verdict follows handler exit disposition.

The 2021 guide's 에러처리 2 (오류상황 대응 부재) and 에러처리 3 (부적절한 예외 처리)
are separated here by what the handler does on exit, not by how broad its
exception clause is. A handler that logs and re-raises is fail-closed and
produces nothing; a handler that returns a success value, an empty container,
or a substitute object leaves the caller believing the operation succeeded.
"""

from __future__ import annotations

import ast
import re

from ..evidence import Evidence
from ..structure import exit_paths, handler_breadth, iter_scope_nodes, worst_exit


def _dotted_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""

EXCEPTION_RULE = "improper-exception-handling"
RESPONSE_RULE = "missing-error-response"

SINK_KIND_BY_EXIT = {
    "return": "return",
    "pass": "pass",
    "continue": "pass",
    "break": "pass",
    "fallthrough": "handler",
    "call": "call",
    "raise": "raise",
}

_EXIT_DESC = {
    "success-literal": "handler returns a success value, hiding the failure from the caller",
    "empty-container": "handler returns an empty value, so downstream policy or data is silently absent",
    "constructed-default": "handler returns a freshly constructed default, replacing the requested state",
    "substitute-value": "handler returns a substitute value instead of signalling the failure",
    "silent-pass": "handler swallows the exception without any error response",
    "silent-continue": "handler continues the loop without any error response",
    "silent-break": "handler breaks out without any error response",
    "handler-falls-through": "handler falls through without raising or returning an error",
    "implicit-none": "handler returns None; whether the caller treats it as failure is undetermined",
    "explicit-none": "handler returns None; whether the caller treats it as failure is undetermined",
    "false-literal": "handler returns False; whether the caller treats it as failure is undetermined",
}

SECURITY_SINK_CALLS = {
    "acquire", "release", "lock", "unlock", "authenticate", "authorize",
    "verify", "verify_signature", "check_permission", "has_permission",
    "check_access", "mask", "sanitize", "scrub", "redact", "encrypt",
    "decrypt", "sign", "validate_token", "decode_token", "checksum", "digest",
}

# Sinks whose *failure* being concealed is itself the weakness: the handler
# hides that a code-execution or deserialization operation went wrong.
# Matched on the fully qualified name only — a bare "loads" would also catch
# json.loads, which is not dangerous.
DANGEROUS_SINK_DOTTED = {
    "eval", "exec", "compile", "__import__",
    "pickle.loads", "pickle.load", "marshal.loads", "marshal.load",
    "yaml.load", "os.system", "os.popen",
    "subprocess.run", "subprocess.call", "subprocess.Popen",
    "subprocess.check_output", "importlib.import_module",
    "render_template_string",
}

# Strong vocabulary names a security control on its own. Weak vocabulary
# (lock, token, filter) is recorded but does not promote by itself: an LLM
# token counter or a loader lock is not a security boundary.
SECURITY_VOCABULARY = re.compile(
    r"auth|mask|sanitiz|redact|polic|signature|permission|secret|security"
    r"|credential|encrypt|decrypt|verif|password|session",
    re.IGNORECASE,
)
WEAK_VOCABULARY = re.compile(r"lock|token|filter", re.IGNORECASE)

BOOLEAN_SUCCESS_PREFIXES = (
    "acquire", "verify", "can_", "is_allowed", "check_", "has_",
    "authorize", "authenticate", "validate",
)

SEVERITY_BY_AMPLIFIER = {
    "weak-vocabulary": "low",
    "dangerous-sink": "critical",
    "security-sink": "critical",
    "boolean-success-contract": "high",
    "security-vocabulary": "high",
}

_SEVERITY_ORDER = ("critical", "high", "medium", "low")


class ExceptionChecker:
    """Structural checker. See walk.STRUCTURAL_CHECKER_CLASSES for the protocol."""

    RULE_IDS = (EXCEPTION_RULE, RESPONSE_RULE)

    def __init__(self, packs: dict, filename: str, tree: ast.Module):
        self.packs = packs
        self.filename = filename
        self.tree = tree
        self.evidence: list[Evidence] = []
        self.syntactic: list[Evidence] = []
        self._owner_by_node: dict[int, str] = {}
        self._tests_by_stmt: dict[int, list[ast.expr]] = {}
        self._next_statement: dict[int, ast.stmt] = {}
        self._index_structure(tree)
        self._call_sites = self._index_call_sites(tree)

    # -- protocol ---------------------------------------------------------

    def check_scope(self, qualname: str, node: ast.AST) -> None:
        for child in iter_scope_nodes(node):
            if isinstance(child, ast.Try):
                for handler in child.handlers:
                    self._check_handler(qualname, child, handler)

    # -- internals --------------------------------------------------------

    def _index_structure(self, tree: ast.Module) -> None:
        """Owner qualname, conditional tests, and next-statement links."""

        def visit(nodes: list[ast.stmt], owner: str) -> None:
            for index, stmt in enumerate(nodes):
                if index + 1 < len(nodes):
                    self._next_statement[id(stmt)] = nodes[index + 1]
                if isinstance(stmt, (ast.If, ast.While)):
                    self._tests_by_stmt[id(stmt)] = [stmt.test]
                elif isinstance(stmt, ast.Assert):
                    self._tests_by_stmt[id(stmt)] = [stmt.test]
                else:
                    self._tests_by_stmt[id(stmt)] = [
                        node.test for node in ast.walk(stmt) if isinstance(node, ast.IfExp)
                    ]
                for node in ast.walk(stmt):
                    self._owner_by_node.setdefault(id(node), owner)
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    child_owner = f"{owner}.{stmt.name}" if owner != "<module>" else stmt.name
                    for node in ast.walk(stmt):
                        self._owner_by_node[id(node)] = child_owner
                    visit(stmt.body, child_owner)
                elif isinstance(stmt, ast.ClassDef):
                    prefix = f"{owner}.{stmt.name}" if owner != "<module>" else stmt.name
                    visit(stmt.body, prefix)
                elif hasattr(stmt, "body"):
                    visit(stmt.body, owner)
                    visit(getattr(stmt, "orelse", []), owner)
                    visit(getattr(stmt, "finalbody", []), owner)
                    for handler in getattr(stmt, "handlers", []):
                        visit(handler.body, owner)

        visit(tree.body, "<module>")

    @staticmethod
    def _index_call_sites(tree: ast.Module) -> dict[str, list[tuple[ast.AST, ast.AST]]]:
        """function short name -> [(call node, innermost statement containing it)].

        The statement must be the innermost one. Binding a call to every
        enclosing statement would make its own function definition count as an
        unguarded call site.
        """
        index: dict[str, list[tuple[ast.AST, ast.AST]]] = {}

        def visit(node: ast.AST, stmt: ast.stmt | None) -> None:
            for child in ast.iter_child_nodes(node):
                inner = child if isinstance(child, ast.stmt) else stmt
                if isinstance(child, ast.Call):
                    if isinstance(child.func, ast.Name):
                        name = child.func.id
                    elif isinstance(child.func, ast.Attribute):
                        name = child.func.attr
                    else:
                        name = ""
                    if name and inner is not None:
                        index.setdefault(name, []).append((child, inner))
                visit(child, inner)

        visit(tree, None)
        return index

    def _enclosing_function(self, node: ast.AST) -> str:
        return self._owner_by_node.get(id(node), "")

    def _call_is_guarded(self, call: ast.Call, stmt: ast.stmt) -> bool:
        # Case 1: the call itself sits inside a conditional test.
        for test in self._tests_by_stmt.get(id(stmt), []):
            if any(item is call for item in ast.walk(test)):
                return True
        # Case 2: the result is bound to a name and the next statement in the
        # same block tests that name.
        if not isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            return False
        targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
        bound = {item.id for item in targets if isinstance(item, ast.Name)}
        if not bound:
            return False
        following = self._next_statement.get(id(stmt))
        if following is None:
            return False
        for test in self._tests_by_stmt.get(id(following), []):
            names = {item.id for item in ast.walk(test) if isinstance(item, ast.Name)}
            if names & bound:
                return True
        return False

    def _resolve_ambiguous(self, qualname: str) -> str:
        """Does any same-file caller treat this function's result as failure?"""
        short_name = qualname.rsplit(".", 1)[-1]
        sites = [
            (call, stmt)
            for call, stmt in self._call_sites.get(short_name, [])
            if self._enclosing_function(call) != qualname
        ]
        if not sites:
            return "undetermined"
        guarded = False
        for call, stmt in sites:
            if self._call_is_guarded(call, stmt):
                guarded = True
            else:
                return "fail-open"
        return "fail-closed" if guarded else "undetermined"

    def _called_names(self, node: ast.AST) -> set[str]:
        names: set[str] = set()
        for child in ast.walk(node):
            if not isinstance(child, ast.Call):
                continue
            if isinstance(child.func, ast.Name):
                names.add(child.func.id)
            elif isinstance(child.func, ast.Attribute):
                names.add(child.func.attr)
        return names

    @staticmethod
    def _dangerous_calls(node: ast.AST) -> list[str]:
        found: list[str] = []
        for child in ast.walk(node):
            if not isinstance(child, ast.Call):
                continue
            dotted = _dotted_name(child.func)
            if dotted in DANGEROUS_SINK_DOTTED and dotted not in found:
                found.append(dotted)
        return sorted(found)

    def _amplifiers(self, try_node: ast.Try, handler: ast.ExceptHandler, qualname: str) -> list[dict]:
        found: list[dict] = []
        body = ast.Module(body=list(try_node.body), type_ignores=[])
        dangerous = self._dangerous_calls(body)
        if dangerous:
            found.append({
                "kind": "dangerous-sink",
                "detail": f"try body calls {', '.join(dangerous)}; the handler hides its failure",
            })
        called = self._called_names(body)
        security_calls = sorted(called & SECURITY_SINK_CALLS)
        if security_calls:
            found.append({
                "kind": "security-sink",
                "detail": f"try body calls {', '.join(security_calls)}",
            })
        short_name = qualname.rsplit(".", 1)[-1]
        if short_name.startswith(BOOLEAN_SUCCESS_PREFIXES):
            found.append({
                "kind": "boolean-success-contract",
                "detail": f"{short_name} names a boolean allow/succeed contract",
            })
        haystack = f"{qualname} {self.filename}"
        match = SECURITY_VOCABULARY.search(haystack)
        if match:
            found.append({
                "kind": "security-vocabulary",
                "detail": f"security vocabulary {match.group(0)!r} in {qualname}",
            })
        elif WEAK_VOCABULARY.search(haystack):
            weak = WEAK_VOCABULARY.search(haystack).group(0)
            found.append({
                "kind": "weak-vocabulary",
                "detail": f"weak vocabulary {weak!r} in {qualname}; does not promote alone",
            })
        return found

    def _check_handler(self, qualname: str, try_node: ast.Try, handler: ast.ExceptHandler) -> None:
        emitted = self._check_handler_semantic(qualname, try_node, handler)
        if EXCEPTION_RULE in emitted or EXCEPTION_RULE not in self.packs:
            return
        syntactic = self.packs[EXCEPTION_RULE].get("syntactic")
        breadth = handler_breadth(handler)
        if not syntactic or breadth not in syntactic.get("except_breadth", ()):
            return
        worst = worst_exit(exit_paths(handler))
        fail_closed = worst is None or worst.exit_class == "fail-closed"
        self.syntactic.append(
            Evidence(
                rule_id=EXCEPTION_RULE,
                file=self.filename,
                function=qualname,
                source_line=handler.lineno,
                source_desc=f"{breadth} except clause",
                sink_line=handler.lineno,
                sink_kind="handler",
                sink_desc=syntactic.get("description", "broad except clause without semantic proof"),
                unguarded_path=(
                    f"except at line {handler.lineno} is {breadth}; handler is fail-closed ({worst.detail if worst else 'no exit'})"
                    if fail_closed else
                    f"except at line {handler.lineno} is {breadth}; handler exit is undetermined but not fail-open"
                ),
                confidence="low",
                severity="low",
                # A fail-closed handler is not a weakness however broad its clause;
                # the row exists so the guide-shape hit is explained, not missed.
                verdict_hint="false_positive" if fail_closed else syntactic.get("verdict_hint", "advisory"),
                method="python-syntactic",
            )
        )

    def _check_handler_semantic(self, qualname: str, try_node: ast.Try, handler: ast.ExceptHandler) -> set[str]:
        """Emit semantic evidence; return the rule IDs emitted for this handler."""
        worst = worst_exit(exit_paths(handler))
        if worst is None or worst.exit_class == "fail-closed":
            return set()
        exit_class = worst.exit_class
        resolution = ""
        if exit_class == "ambiguous":
            resolution = self._resolve_ambiguous(qualname)
            if resolution == "fail-closed":
                return set()
            exit_class = "fail-open" if resolution == "fail-open" else "ambiguous"
        amplifiers = self._amplifiers(try_node, handler, qualname)
        promoting = [item for item in amplifiers if item["kind"] != "weak-vocabulary"]
        breadth = handler_breadth(handler)
        if exit_class == "ambiguous":
            verdict_hint = "needs_review"
        elif promoting:
            verdict_hint = "confirmed"
        else:
            verdict_hint = "advisory"
        severity = "low"
        for item in amplifiers:
            candidate = SEVERITY_BY_AMPLIFIER[item["kind"]]
            if candidate == "critical" and exit_class != "fail-open":
                candidate = "high"
            if _SEVERITY_ORDER.index(candidate) < _SEVERITY_ORDER.index(severity):
                severity = candidate
        emitted: set[str] = set()
        for rule_id in self._rules_for(exit_class, bool(promoting)):
            if rule_id not in self.packs:
                continue
            emitted.add(rule_id)
            self.evidence.append(
                Evidence(
                    rule_id=rule_id,
                    file=self.filename,
                    function=qualname,
                    source_line=handler.lineno,
                    source_desc=f"{breadth} except clause",
                    sink_line=worst.line,
                    sink_kind=SINK_KIND_BY_EXIT[worst.kind],
                    sink_desc=_EXIT_DESC[worst.detail],
                    guards=list(amplifiers),
                    unguarded_path=(
                        f"except at line {handler.lineno} exits at line {worst.line} "
                        f"as {exit_class} ({worst.detail})"
                        + (f"; caller contract: {resolution}" if resolution else "")
                    ),
                    confidence="high" if promoting else "medium",
                    severity=severity,
                    verdict_hint=verdict_hint,
                )
            )
        return emitted

    def _rules_for(self, exit_class: str, amplified: bool) -> tuple[str, ...]:
        if exit_class == "swallow":
            # A swallowed exception is always a missing error response. It is
            # additionally an improper exception handling weakness when an
            # amplifier shows a security-relevant value continuing downstream.
            return (RESPONSE_RULE, EXCEPTION_RULE) if amplified else (RESPONSE_RULE,)
        return (EXCEPTION_RULE,)
