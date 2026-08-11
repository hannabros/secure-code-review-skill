"""Structural AST analysis: scope-local traversal and except-handler exit paths.

`cfg.FunctionFlow` tracks reachability for the null-state lattice but never
reports which statement ended a path. Exception verdicts need the terminator
itself, so this module enumerates exit paths directly using the same
branch-termination semantics.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from dataclasses import dataclass

# Ordered most to least dangerous; `worst_exit` relies on this order.
EXIT_CLASSES = ("fail-open", "swallow", "ambiguous", "fail-closed")

# ClassDef is deliberately absent: `walk._scopes` yields methods as their own
# scopes but never the class itself, so a statement written directly in a class
# body would otherwise be visited by nobody.
_SCOPE_BOUNDARIES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)

_PROCESS_EXIT = {"sys.exit", "os._exit", "os.abort", "exit", "quit"}

_BROAD_EXCEPTIONS = {"Exception", "BaseException"}


@dataclass(frozen=True)
class ExitPath:
    line: int
    kind: str        # return | raise | pass | continue | break | call | fallthrough
    exit_class: str  # one of EXIT_CLASSES
    detail: str


def iter_scope_nodes(node: ast.AST) -> Iterator[ast.AST]:
    """Every node belonging to `node`'s own scope, not to nested scopes.

    `node` itself is not yielded, so passing a FunctionDef walks its body
    without immediately stopping at the boundary check.
    """
    for child in ast.iter_child_nodes(node):
        if isinstance(child, _SCOPE_BOUNDARIES):
            continue
        yield child
        yield from iter_scope_nodes(child)


def handler_breadth(handler: ast.ExceptHandler) -> str:
    if handler.type is None:
        return "bare"
    names = {
        item.id if isinstance(item, ast.Name) else item.attr
        for item in ast.walk(handler.type)
        if isinstance(item, (ast.Name, ast.Attribute))
    }
    return "broad" if names & _BROAD_EXCEPTIONS else "narrow"


def _dotted(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _is_process_exit(node: ast.expr) -> bool:
    return isinstance(node, ast.Call) and _dotted(node.func) in _PROCESS_EXIT


def _classify_return(stmt: ast.Return) -> tuple[str, str]:
    """(exit_class, detail) for a return statement inside a handler."""
    value = stmt.value
    if value is None:
        return "ambiguous", "implicit-none"
    if isinstance(value, ast.Constant):
        if value.value is None:
            return "ambiguous", "explicit-none"
        if value.value is False:
            return "ambiguous", "false-literal"
        if value.value is True:
            return "fail-open", "success-literal"
        if value.value in ("", 0):
            return "fail-open", "empty-container"
        return "fail-open", "substitute-value"
    if isinstance(value, (ast.Dict, ast.List, ast.Set, ast.Tuple)):
        members = value.keys if isinstance(value, ast.Dict) else value.elts
        return "fail-open", "empty-container" if not members else "substitute-value"
    if isinstance(value, ast.Call):
        return "fail-open", "constructed-default"
    return "fail-open", "substitute-value"


def _terminator(stmt: ast.stmt) -> ExitPath:
    if isinstance(stmt, ast.Return):
        exit_class, detail = _classify_return(stmt)
        return ExitPath(stmt.lineno, "return", exit_class, detail)
    if isinstance(stmt, ast.Raise):
        return ExitPath(stmt.lineno, "raise", "fail-closed", "re-raise")
    if isinstance(stmt, ast.Pass):
        return ExitPath(stmt.lineno, "pass", "swallow", "silent-pass")
    if isinstance(stmt, ast.Continue):
        return ExitPath(stmt.lineno, "continue", "swallow", "silent-continue")
    if isinstance(stmt, ast.Break):
        return ExitPath(stmt.lineno, "break", "swallow", "silent-break")
    raise AssertionError(f"not a terminator: {type(stmt).__name__}")


def _fallthrough(stmts: list[ast.stmt], fallback: int) -> ExitPath:
    line = (stmts[-1].end_lineno or stmts[-1].lineno) if stmts else fallback
    return ExitPath(line, "fallthrough", "swallow", "handler-falls-through")


def _walk(stmts: list[ast.stmt], fallback: int) -> list[ExitPath]:
    for index, stmt in enumerate(stmts):
        rest = list(stmts[index + 1:])
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Pass, ast.Continue, ast.Break)):
            return [_terminator(stmt)]
        if isinstance(stmt, ast.Expr) and _is_process_exit(stmt.value):
            return [ExitPath(stmt.lineno, "call", "fail-closed", "process-exit")]
        if isinstance(stmt, ast.If):
            return _branch(stmt.body, rest, stmt.lineno) + _branch(stmt.orelse, rest, stmt.lineno)
        if isinstance(stmt, ast.Try):
            paths = _branch(list(stmt.body) + list(stmt.orelse), rest, stmt.lineno)
            for handler in stmt.handlers:
                paths += _branch(handler.body, rest, handler.lineno)
            if stmt.finalbody:
                paths += _branch(stmt.finalbody, rest, stmt.lineno)
            return paths
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            return _branch(stmt.body, rest, stmt.lineno)
        if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            # The loop body may exit, or the loop may finish and fall into `rest`.
            return _branch(stmt.body, rest, stmt.lineno) + _walk(rest, stmt.lineno)
    return [_fallthrough(stmts, fallback)]


def _branch(inner: list[ast.stmt], rest: list[ast.stmt], fallback: int) -> list[ExitPath]:
    if not inner:
        return _walk(rest, fallback)
    resolved: list[ExitPath] = []
    for path in _walk(list(inner), fallback):
        if path.kind == "fallthrough":
            resolved.extend(_walk(rest, path.line))
        else:
            resolved.append(path)
    return resolved


def exit_paths(handler: ast.ExceptHandler) -> list[ExitPath]:
    """Every distinct way control leaves `handler`, deduplicated and ordered.

    A fallthrough is reported on the `except` line, not on the last statement:
    the finding gate requires an ExceptHandler node at the claimed sink line,
    and only the clause line carries one.
    """
    seen: dict[tuple, ExitPath] = {}
    for path in _walk(list(handler.body), handler.lineno):
        if path.kind == "fallthrough":
            path = ExitPath(handler.lineno, "fallthrough", path.exit_class, path.detail)
        seen.setdefault((path.line, path.kind, path.exit_class, path.detail), path)
    return sorted(seen.values(), key=lambda item: (item.line, item.kind))


def worst_exit(paths: list[ExitPath]) -> ExitPath | None:
    if not paths:
        return None
    return min(paths, key=lambda item: (EXIT_CLASSES.index(item.exit_class), item.line))
