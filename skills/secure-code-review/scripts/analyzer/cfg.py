"""Structured flow interpreter: statement-order execution with branch forks."""

from __future__ import annotations

import ast

from .conditions import refine
from .state import Env, Null, VarState, names_in


def _assigned_names(target: ast.expr):
    if isinstance(target, ast.Name):
        yield target.id
    elif isinstance(target, (ast.Tuple, ast.List)):
        for element in target.elts:
            yield from _assigned_names(element)
    elif isinstance(target, ast.Starred):
        yield from _assigned_names(target.value)


# Shapes conditions.refine can narrow from; anything else is not worth keeping.
_FLAG_TESTS = (ast.Compare, ast.UnaryOp, ast.BoolOp, ast.Call)


class FunctionFlow:
    def __init__(self, checker):
        self.checker = checker
        self._reported: set[tuple[int, str]] = set()

    # ---- statements ----------------------------------------------------

    def run(self, body: list[ast.stmt], env: Env) -> Env:
        for stmt in body:
            if not env.reachable:
                break
            env = self.exec_stmt(stmt, env)
        return env

    def exec_stmt(self, stmt: ast.stmt, env: Env) -> Env:
        if isinstance(stmt, ast.Assign):
            self.eval_expr(stmt.value, env)
            state = self.checker.state_for_value(stmt.value, env)
            for target in stmt.targets:
                self._bind(target, stmt.value, state, env)
            return env
        if isinstance(stmt, ast.AnnAssign):
            if stmt.value is not None:
                self.eval_expr(stmt.value, env)
                state = self.checker.state_for_value(stmt.value, env)
                self._bind(stmt.target, stmt.value, state, env)
            return env
        if isinstance(stmt, ast.AugAssign):
            self.eval_expr(stmt.value, env)
            if isinstance(stmt.target, ast.Name):
                self._sink(stmt.target, env, "arith", stmt.target.id)
                env.set(stmt.target.id, VarState())
            return env
        if isinstance(stmt, ast.Expr):
            self.eval_expr(stmt.value, env)
            return env
        if isinstance(stmt, ast.Return):
            if stmt.value is not None:
                self.eval_expr(stmt.value, env)
            env.reachable = False
            return env
        if isinstance(stmt, ast.Raise):
            if stmt.exc is not None:
                self.eval_expr(stmt.exc, env)
            env.reachable = False
            return env
        if isinstance(stmt, (ast.Break, ast.Continue)):
            env.reachable = False
            return env
        if isinstance(stmt, ast.If):
            self.eval_expr(stmt.test, env)
            out_true = self.run(stmt.body, refine(env, stmt.test, True))
            out_false = self.run(stmt.orelse, refine(env, stmt.test, False))
            return Env.join(out_true, out_false)
        if isinstance(stmt, ast.While):
            self.eval_expr(stmt.test, env)
            after_body = self.run(stmt.body, refine(env, stmt.test, True))
            merged = Env.join(env, after_body)
            merged.reachable = True  # loop may run zero times
            out = refine(merged, stmt.test, False)
            return self.run(stmt.orelse, out) if stmt.orelse else out
        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            if isinstance(stmt.iter, ast.Name):
                self._sink(stmt.iter, env, "iterate", stmt.iter.id)
            self.eval_expr(stmt.iter, env)
            for name in _assigned_names(stmt.target):
                env.set(name, VarState())
            after_body = self.run(stmt.body, env.copy())
            merged = Env.join(env, after_body)
            merged.reachable = True
            return self.run(stmt.orelse, merged) if stmt.orelse else merged
        if isinstance(stmt, ast.Try):
            body_out = self.run(stmt.body, env.copy())
            handler_base = Env.join(env, body_out)
            handler_base.reachable = True  # the exception path is always possible
            handler_outs = []
            for handler in stmt.handlers:
                handler_env = handler_base.copy()
                if handler.name:
                    handler_env.set(handler.name, VarState())
                handler_outs.append(self.run(handler.body, handler_env))
            else_out = self.run(stmt.orelse, body_out) if stmt.orelse else body_out
            out = else_out
            for handler_out in handler_outs:
                out = Env.join(out, handler_out)
            if stmt.finalbody:
                out = self.run(stmt.finalbody, out)
            return out
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                self.eval_expr(item.context_expr, env)
                if item.optional_vars is not None:
                    for name in _assigned_names(item.optional_vars):
                        env.set(name, VarState())
            return self.run(stmt.body, env)
        if isinstance(stmt, ast.Assert):
            self.eval_expr(stmt.test, env)
            return refine(env, stmt.test, True)
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            env.set(stmt.name, VarState(Null.NOT_NONE))
            return env  # nested scopes are analyzed separately by walk.py
        if isinstance(stmt, ast.Delete):
            for target in stmt.targets:
                for name in _assigned_names(target):
                    env.vars.pop(name, None)
            return env
        # Global/Nonlocal/Import/Pass and anything else: evaluate child exprs.
        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.expr):
                self.eval_expr(child, env)
        return env

    def _bind(self, target: ast.expr, value: ast.expr, state: VarState, env: Env) -> None:
        if isinstance(target, ast.Name):
            env.set(target.id, state)
            if isinstance(value, _FLAG_TESTS) and target.id not in names_in(value):
                env.flags[target.id] = value
        else:
            if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
                self._sink(target, env, "attribute", target.value.id)
            if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
                self._sink(target, env, "subscript", target.value.id)
            for name in _assigned_names(target):
                env.set(name, VarState())

    # ---- expressions ---------------------------------------------------

    def eval_expr(self, node: ast.expr | None, env: Env) -> None:
        if node is None:
            return
        if isinstance(node, ast.BoolOp):
            running = env
            for index, value in enumerate(node.values):
                if index > 0:
                    running = refine(running, node.values[index - 1], isinstance(node.op, ast.And))
                self.eval_expr(value, running)
            return
        if isinstance(node, ast.IfExp):
            self.eval_expr(node.test, env)
            self.eval_expr(node.body, refine(env, node.test, True))
            self.eval_expr(node.orelse, refine(env, node.test, False))
            return
        if isinstance(node, ast.NamedExpr):
            self.eval_expr(node.value, env)
            if isinstance(node.target, ast.Name):
                env.set(node.target.id, self.checker.state_for_value(node.value, env))
            return
        if isinstance(node, ast.Lambda):
            return  # lambda bodies are separate scopes
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            for generator in node.generators:
                if isinstance(generator.iter, ast.Name):
                    self._sink(generator.iter, env, "iterate", generator.iter.id)
                self.eval_expr(generator.iter, env)
            return  # element exprs use comprehension-local bindings
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                self._sink(node, env, "call", node.func.id)
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                self._sink(node.func, env, "method", node.func.value.id)
                self.eval_expr(node.func.value, env)
            else:
                self.eval_expr(node.func, env)
            for argument in node.args:
                self.eval_expr(argument, env)
            for keyword in node.keywords:
                self.eval_expr(keyword.value, env)
            return
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and isinstance(node.ctx, ast.Load):
                self._sink(node, env, "attribute", node.value.id)
            self.eval_expr(node.value, env)
            return
        if isinstance(node, ast.Subscript):
            if isinstance(node.value, ast.Name) and isinstance(node.ctx, ast.Load):
                self._sink(node, env, "subscript", node.value.id)
            self.eval_expr(node.value, env)
            self.eval_expr(node.slice, env)
            return
        if isinstance(node, ast.BinOp):
            if isinstance(node.left, ast.Name):
                self._sink(node, env, "arith", node.left.id)
            if isinstance(node.right, ast.Name):
                self._sink(node, env, "arith", node.right.id)
            self.eval_expr(node.left, env)
            self.eval_expr(node.right, env)
            return
        if isinstance(node, ast.Await):
            self.eval_expr(node.value, env)
            return
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self.eval_expr(child, env)

    def _sink(self, node: ast.AST, env: Env, sink_kind: str, name: str) -> None:
        key = (getattr(node, "lineno", 0), name)
        if key in self._reported:
            return
        self._reported.add(key)
        self.checker.check_sink(node, env, sink_kind, name)
