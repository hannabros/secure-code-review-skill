"""Debug-code checker: debug output that carries secret-vocabulary values.

Leftover debug output is only a weakness when it writes something worth
protecting. This checker therefore emits evidence for two shapes: a debug call
whose arguments name a credential, header, or cookie, and an unconditional
debugger hook. A bare print or logger.debug of a loop counter is left to the
regex probe and the per-control manual check.
"""

from __future__ import annotations

import ast
import re

from ..evidence import Evidence
from ..structure import iter_scope_nodes

RULE_ID = "debug-code-left-in-production"

DEBUG_CALLS = {"debug", "print", "pprint"}
DEBUGGER_CALLS = {"breakpoint", "pdb.set_trace", "pdb.Pdb", "pudb.set_trace"}

SECRET_VOCABULARY = re.compile(
    r"api[_-]?key|secret|token|password|passwd|credential|authoriz"
    r"|cookie|header|private[_-]?key|session[_-]?id|bearer",
    re.IGNORECASE,
)


def _dotted(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _enables_debug_flag(node: ast.Assign) -> bool:
    """`DEBUG = True` or `app.debug = True`: the guide's debug-mode example."""
    if not (isinstance(node.value, ast.Constant) and node.value.value is True):
        return False
    return any(_dotted(target).rsplit(".", 1)[-1].lower() == "debug" for target in node.targets)


def _is_debug_output(call: ast.Call) -> bool:
    if isinstance(call.func, ast.Attribute):
        name = call.func.attr
    elif isinstance(call.func, ast.Name):
        name = call.func.id
    else:
        return False
    # `logger.debug`, `print`, and project wrappers such as `_log_debug_event`.
    return name in DEBUG_CALLS or "log_debug" in name or name.startswith("debug_")


def _secret_terms(call: ast.Call) -> list[str]:
    """Secret vocabulary appearing in argument identifiers or literal keys."""
    found: list[str] = []
    skip: set[int] = set()
    for argument in list(call.args) + [keyword.value for keyword in call.keywords]:
        for node in ast.walk(argument):
            # `headers.get('Content-Type')` / `headers['Content-Type']` reads one
            # named entry: only the key says whether it is secret, not the container.
            if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
                skip.add(id(node.value))
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "get"
                and node.args
                and isinstance(node.args[0], ast.Constant)
            ):
                skip.add(id(node.func.value))
            if id(node) in skip:
                continue
            text = ""
            if isinstance(node, ast.Name):
                text = node.id
            elif isinstance(node, ast.Attribute):
                text = node.attr
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                text = node.value
            if not text:
                continue
            match = SECRET_VOCABULARY.search(text)
            if match and match.group(0) not in found:
                found.append(match.group(0))
    return found


class DebugCodeChecker:
    """Structural checker. See walk.STRUCTURAL_CHECKER_CLASSES for the protocol."""

    RULE_IDS = (RULE_ID,)

    def __init__(self, packs: dict, filename: str, tree: ast.Module):
        self.packs = packs
        self.filename = filename
        self.tree = tree
        self.evidence: list[Evidence] = []
        self.syntactic: list[Evidence] = []

    def check_scope(self, qualname: str, node: ast.AST) -> None:
        if RULE_ID not in self.packs:
            return
        for child in iter_scope_nodes(node):
            if isinstance(child, ast.Assign) and _enables_debug_flag(child):
                self._emit(qualname, child, "debug mode is switched on; production must run with it off", [], "medium", kind="literal")
            if not isinstance(child, ast.Call):
                continue
            if any(k.arg == "debug" and isinstance(k.value, ast.Constant) and k.value.value is True for k in child.keywords):
                self._emit(qualname, child, "debug=True starts the application in debug mode", [], "medium")
            dotted = _dotted(child.func)
            if dotted in DEBUGGER_CALLS:
                self._emit(qualname, child, "interactive debugger hook left in the code", [], "high")
                continue
            if not _is_debug_output(child):
                continue
            terms = _secret_terms(child)
            if not terms:
                self._emit_syntactic(qualname, child)
                continue
            self._emit(
                qualname,
                child,
                f"debug output writes {', '.join(terms)} to the log",
                terms,
                "high",
            )

    def _emit(self, qualname: str, call: ast.AST, description: str, terms: list[str], severity: str, kind: str = "call") -> None:
        self.evidence.append(
            Evidence(
                rule_id=RULE_ID,
                file=self.filename,
                function=qualname,
                source_line=call.lineno,
                source_desc=_dotted(getattr(call, "func", None)) or "debug flag",
                sink_line=call.lineno,
                sink_kind=kind,
                sink_desc=description,
                guards=[{"kind": "secret-vocabulary", "detail": term} for term in terms],
                unguarded_path=f"line {call.lineno}: {description}",
                confidence="high",
                severity=severity,
                verdict_hint="confirmed",
            )
        )

    def _emit_syntactic(self, qualname: str, call: ast.Call) -> None:
        syntactic = self.packs[RULE_ID].get("syntactic")
        if not syntactic:
            return
        self.syntactic.append(
            Evidence(
                rule_id=RULE_ID,
                file=self.filename,
                function=qualname,
                source_line=call.lineno,
                source_desc=_dotted(call.func) or "debug call",
                sink_line=call.lineno,
                sink_kind="call",
                sink_desc=syntactic.get("description", "debug output without secret arguments"),
                unguarded_path=f"debug call at line {call.lineno} has no secret-vocabulary argument",
                confidence="low",
                severity="low",
                verdict_hint=syntactic.get("verdict_hint", "advisory"),
                method="python-syntactic",
            )
        )
