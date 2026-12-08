"""Refine variable null-states under an assumed branch condition."""

from __future__ import annotations

import ast

from .state import Env, Guard, Null, VarState


def refine(env: Env, test: ast.expr, assume: bool) -> Env:
    out = env.copy()
    _refine(out, test, assume)
    return out


def _mark(env: Env, name: str, null: Null, kind: str, line: int) -> None:
    prev = env.get(name)
    env.narrow(
        name,
        VarState(null, prev.source_line, prev.source_desc, prev.guards + (Guard(line, kind),)),
    )


def _proves_not_none(test: ast.Call) -> bool:
    """isinstance always narrows; hasattr only for non-dunder attributes.

    `hasattr(None, "__class__")` is True, so a dunder probe proves nothing.
    """
    if test.func.id == "isinstance":
        return True
    if len(test.args) < 2:
        return False
    name = test.args[1]
    if not (isinstance(name, ast.Constant) and isinstance(name.value, str)):
        return False
    return not (name.value.startswith("__") and name.value.endswith("__"))


def _refine(env: Env, test: ast.expr, assume: bool) -> None:
    if isinstance(test, ast.Name):
        if assume:
            _mark(env, test.id, Null.NOT_NONE, "truthiness", test.lineno)
        # Falsy branch: value may be None, '' or 0 — no null narrowing.
        flag_test = env.flags.get(test.id)
        if flag_test is not None:
            _refine(env, flag_test, assume)
        return
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        _refine(env, test.operand, not assume)
        return
    if isinstance(test, ast.NamedExpr):
        if isinstance(test.target, ast.Name) and assume:
            _mark(env, test.target.id, Null.NOT_NONE, "truthiness", test.lineno)
        return
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        left = test.left
        if isinstance(left, ast.NamedExpr) and isinstance(left.target, ast.Name):
            name = left.target.id  # while (m := probe()) is not None
        elif isinstance(left, ast.Name):
            name = left.id
        else:
            name = None
        comparator = test.comparators[0]
        if name is None or not (isinstance(comparator, ast.Constant) and comparator.value is None):
            return
        op = test.ops[0]
        if isinstance(op, (ast.Is, ast.Eq)):
            _mark(env, name, Null.NONE if assume else Null.NOT_NONE, "is-none", test.lineno)
        elif isinstance(op, (ast.IsNot, ast.NotEq)):
            _mark(env, name, Null.NOT_NONE if assume else Null.NONE, "is-not-none", test.lineno)
        return
    if (
        isinstance(test, ast.Call)
        and isinstance(test.func, ast.Name)
        and test.func.id == "bool"
        and len(test.args) == 1
        and not test.keywords
    ):
        _refine(env, test.args[0], assume)  # bool(x) tests exactly what `x` does
        return
    if (
        isinstance(test, ast.Call)
        and isinstance(test.func, ast.Name)
        and test.func.id in {"isinstance", "hasattr"}
        and test.args
        and isinstance(test.args[0], ast.Name)
    ):
        if assume and _proves_not_none(test):
            _mark(env, test.args[0].id, Null.NOT_NONE, test.func.id, test.lineno)
        return
    if isinstance(test, ast.BoolOp):
        if isinstance(test.op, ast.And) and assume:
            for value in test.values:
                _refine(env, value, True)
        elif isinstance(test.op, ast.Or) and not assume:
            for value in test.values:
                _refine(env, value, False)
        return
