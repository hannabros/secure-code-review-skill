"""Same-file function return summaries and Optional annotation parsing."""

from __future__ import annotations

import ast


def _is_none_constant(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def is_optional_annotation(node: ast.expr | None) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.Name):
        return node.id == "Optional"
    if isinstance(node, ast.Attribute):
        return node.attr == "Optional"
    if isinstance(node, ast.Subscript):
        return is_optional_annotation(node.value)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return (
            _is_none_constant(node.left)
            or _is_none_constant(node.right)
            or is_optional_annotation(node.left)
            or is_optional_annotation(node.right)
        )
    return False


def _returns_of(func: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.Return]:
    found: list[ast.Return] = []
    stack: list[ast.AST] = list(func.body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            continue  # nested scopes return for themselves
        if isinstance(node, ast.Return):
            found.append(node)
        stack.extend(ast.iter_child_nodes(node))
    return found


def _may_return_none(func: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    if is_optional_annotation(func.returns):
        return True
    returns = _returns_of(func)
    if not any(item.value is not None for item in returns):
        return True  # procedure: every call yields None
    return any(item.value is None or _is_none_constant(item.value) for item in returns)


def function_summaries(tree: ast.Module) -> dict[str, bool]:
    summaries: dict[str, bool] = {}

    def visit(nodes, prefix: str) -> None:
        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qualname = f"{prefix}{node.name}"
                if not node.decorator_list:
                    summaries[qualname] = _may_return_none(node)
                visit(node.body, f"{qualname}.")
            elif isinstance(node, ast.ClassDef):
                visit(node.body, f"{prefix}{node.name}.")

    visit(tree.body, "")
    return summaries
