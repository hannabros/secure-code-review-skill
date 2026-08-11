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


def _is_debug_output(call: ast.Call) -> bool:
    if isinstance(call.func, ast.Attribute):
        return call.func.attr in DEBUG_CALLS
    if isinstance(call.func, ast.Name):
        return call.func.id in DEBUG_CALLS
    return False


def _secret_terms(call: ast.Call) -> list[str]:
    """Secret vocabulary appearing in argument identifiers or literal keys."""
    found: list[str] = []
    for argument in list(call.args) + [keyword.value for keyword in call.keywords]:
        for node in ast.walk(argument):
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

    def check_scope(self, qualname: str, node: ast.AST) -> None:
        if RULE_ID not in self.packs:
            return
        for child in iter_scope_nodes(node):
            if not isinstance(child, ast.Call):
                continue
            dotted = _dotted(child.func)
            if dotted in DEBUGGER_CALLS:
                self._emit(qualname, child, "interactive debugger hook left in the code", [], "high")
                continue
            if not _is_debug_output(child):
                continue
            terms = _secret_terms(child)
            if not terms:
                continue
            self._emit(
                qualname,
                child,
                f"debug output writes {', '.join(terms)} to the log",
                terms,
                "high",
            )

    def _emit(self, qualname: str, call: ast.Call, description: str, terms: list[str], severity: str) -> None:
        self.evidence.append(
            Evidence(
                rule_id=RULE_ID,
                file=self.filename,
                function=qualname,
                source_line=call.lineno,
                source_desc=_dotted(call.func) or "debug call",
                sink_line=call.lineno,
                sink_kind="call",
                sink_desc=description,
                guards=[{"kind": "secret-vocabulary", "detail": term} for term in terms],
                unguarded_path=f"debug call at line {call.lineno} reaches the log unconditionally",
                confidence="high",
                severity=severity,
                verdict_hint="confirmed",
            )
        )
