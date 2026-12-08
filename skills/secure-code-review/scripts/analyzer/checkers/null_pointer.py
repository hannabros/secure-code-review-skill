"""Null-pointer checker: pack-driven Optional sources and dereference sinks."""

from __future__ import annotations

import ast

from ..conditions import refine
from ..evidence import Evidence
from ..state import Env, Null, VarState, join_null
from ..summary import is_optional_annotation

CONFIDENCE = {Null.NONE: "high", Null.MAYBE_NONE: "medium"}


REQUEST_MAPPINGS = {"POST", "GET", "args", "form", "headers", "cookies", "COOKIES", "query_params", "values", "META"}


def _is_request_mapping(node: ast.expr) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and node.attr in REQUEST_MAPPINGS
        and _dotted(node.value).rsplit(".", 1)[-1] == "request"
    )


def _dotted(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


_MAPPING_ANNOTATIONS = {"dict", "Dict", "Mapping", "MutableMapping", "defaultdict", "OrderedDict", "Any", "typing", "collections"}


def _root_name(node: ast.expr) -> str:
    """Leftmost Name of a dotted chain: `a.b.c` -> 'a'."""
    while isinstance(node, ast.Attribute):
        node = node.value
    return node.id if isinstance(node, ast.Name) else ""


def _narrowed_by_isinstance(test: ast.expr, value: ast.expr) -> bool:
    """True when `test` is isinstance(<expr>, T) and `value` is that same <expr>.

    Covers `x = spec.get('k') if isinstance(spec.get('k'), str) else ''`, where
    the narrowed expression is a call rather than a plain name.
    """
    if not (
        isinstance(test, ast.Call)
        and isinstance(test.func, ast.Name)
        and test.func.id == "isinstance"
        and test.args
    ):
        return False
    return ast.dump(test.args[0]) == ast.dump(value)


class NullChecker:
    NODE_TYPES = (ast.Attribute, ast.Subscript, ast.Call, ast.BinOp, ast.For)

    def __init__(
        self,
        pack: dict,
        filename: str,
        summaries: dict[str, bool],
        imported_modules: set[str] | None = None,
        local_classes: set[str] | None = None,
        compiled_patterns: set[str] | None = None,
    ):
        self.pack = pack
        self.rule_id = pack["rule_id"]
        self.filename = filename
        self.summaries = summaries
        self.imported_modules = imported_modules or set()
        self.local_classes = local_classes or set()
        self.compiled_patterns = compiled_patterns or set()
        self.library_objects: set[str] = set()
        self.none_safe = set(pack.get("none_safe_callees", []))
        self.method_sources = {}
        self.function_sources = {}
        for source in pack["sources"]:
            if source["kind"] == "method-call":
                for name in source["names"]:
                    self.method_sources[name] = source
            elif source["kind"] == "function-call":
                for name in source["names"]:
                    self.function_sources[name] = source
        self.evidence: list[Evidence] = []
        self.current_function = "<module>"

    # ---- scope entry ----------------------------------------------------

    def enter_function(self, qualname: str, node) -> Env:
        self.current_function = qualname
        self.library_objects = self._library_objects(node)
        env = Env()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            arguments = node.args
            for arg in [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]:
                if is_optional_annotation(arg.annotation):
                    env.set(
                        arg.arg,
                        VarState(Null.MAYBE_NONE, arg.lineno, f"Optional parameter {arg.arg!r}"),
                    )
        return env

    def _library_objects(self, node) -> set[str]:
        """Names bound to an object rather than a mapping.

        Two shapes: a call on an imported module (`s = requests.session()`) and a
        call on a class defined in this file (`s = CustomSession()`). `.get()` on
        either is an API call, not a mapping lookup.
        """
        found: set[str] = set()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            # A parameter annotated with a non-mapping class (`client: httpx.AsyncClient`).
            for arg in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]:
                if arg.annotation is not None and not is_optional_annotation(arg.annotation):
                    if _root_name(arg.annotation) not in _MAPPING_ANNOTATIONS:
                        found.add(arg.arg)
        for item in ast.walk(node):
            if isinstance(item, ast.Assign):
                pairs = [(item.targets, item.value)]
            elif isinstance(item, ast.AnnAssign):
                pairs = [([item.target], item.value)]
            elif isinstance(item, (ast.With, ast.AsyncWith)):
                pairs = [([w.optional_vars], w.context_expr) for w in item.items if w.optional_vars]
            else:
                continue
            for targets, value in pairs:
                if isinstance(value, ast.Call):
                    if not self._is_object_constructor(value):
                        continue
                elif not (isinstance(value, ast.Attribute) and _root_name(value) == "self"):
                    continue  # `x = self._client` is an object; `x = data["k"]` may be a mapping
                for target in targets:
                    if isinstance(target, ast.Name):
                        found.add(target.id)
        return found

    def _is_object_constructor(self, call: ast.Call) -> bool:
        """`module.thing()`, `LocalClass()` or `self.method()` yield objects, not mappings."""
        if isinstance(call.func, ast.Attribute):
            root = _root_name(call.func)
            return root in self.imported_modules or root == "self"
        if isinstance(call.func, ast.Name):
            return call.func.id in self.local_classes
        return False

    # ---- checker protocol -------------------------------------------------

    def state_for_value(self, node: ast.expr, env: Env) -> VarState:
        if isinstance(node, ast.Constant):
            if node.value is None:
                return VarState(Null.NONE, node.lineno, "None literal")
            return VarState(Null.NOT_NONE)
        if isinstance(node, ast.Name):
            return env.get(node.id)
        if isinstance(node, ast.Await):
            return self.state_for_value(node.value, env)
        if isinstance(node, ast.BoolOp):
            first = self.state_for_value(node.values[0], env)
            last = self.state_for_value(node.values[-1], env)
            if isinstance(node.op, ast.Or):
                # Result is a truthy earlier operand (never None) or the last one.
                return VarState(
                    last.null,
                    last.source_line if last.tracked else None,
                    last.source_desc if last.tracked else "",
                )
            # and: result is a falsy earlier operand (possibly None) or the last one.
            if Null.MAYBE_NONE in (first.null, last.null) or first.null is Null.NONE:
                null = Null.MAYBE_NONE
            else:
                null = last.null
            keeper = first if first.tracked else last
            return VarState(null, keeper.source_line, keeper.source_desc)
        if isinstance(node, ast.IfExp):
            # Each arm is evaluated under its own branch assumption, so
            # `x = x if x is not None else {}` yields NOT_NONE on both sides.
            if _narrowed_by_isinstance(node.test, node.body):
                body = VarState(Null.NOT_NONE)
            else:
                body = self.state_for_value(node.body, refine(env, node.test, True))
            orelse = self.state_for_value(node.orelse, refine(env, node.test, False))
            keeper = body if body.tracked else orelse
            return VarState(join_null(body.null, orelse.null), keeper.source_line, keeper.source_desc)
        if isinstance(node, ast.Call):
            return self._call_state(node, env)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.Dict, ast.JoinedStr,
                             ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            return VarState(Null.NOT_NONE)
        return VarState()

    def _call_state(self, node: ast.Call, env: Env) -> VarState:
        dotted = _dotted(node.func)
        selector = None
        label = dotted
        if isinstance(node.func, ast.Attribute) and node.func.attr in self.method_sources:
            selector = self.method_sources[node.func.attr]
            label = f".{node.func.attr}()"
            receiver = node.func.value
            if selector.get("receiver") == "compiled-regex":
                # Decided by the binding alone: `p = re.compile(..)` also looks
                # like a library object, which the branch below would drop.
                if not (isinstance(receiver, ast.Name) and receiver.id in self.compiled_patterns):
                    selector = None
            elif _is_request_mapping(receiver):
                pass  # `request.POST.get('name')`: the guide's own None-deref source
            elif not isinstance(receiver, ast.Name) or (
                receiver.id in self.imported_modules or receiver.id in self.library_objects
            ):
                # `requests.get(url)` / `client.get(url)` / `self._client().search()`
                # are library calls, not mapping or regex lookups. A dotted
                # function source below may still match.
                selector = None
        if dotted in self.function_sources:
            selector = self.function_sources[dotted]
            label = f"{dotted}()"
        if selector is not None:
            positional = len(node.args)
            maximum = selector.get("max_positional_args")
            minimum = selector.get("min_positional_args")
            default_index = selector.get("default_param_index")
            if minimum is not None and positional < minimum:
                selector = None
            elif default_index is not None and positional > default_index:
                default = node.args[default_index]
                if isinstance(default, ast.Constant) and default.value is None:
                    return VarState(Null.MAYBE_NONE, node.lineno, f"{label} with None default")
                return self.state_for_value(default, env)
            elif maximum is not None and positional > maximum:
                selector = None
            if selector is not None:
                return VarState(Null.MAYBE_NONE, node.lineno, f"{label} may return None")
        if dotted and self.summaries.get(dotted):
            return VarState(Null.MAYBE_NONE, node.lineno, f"{dotted}() may return None")
        return VarState()

    def check_sink(self, node: ast.AST, env: Env, sink_kind: str, name: str) -> None:
        if sink_kind == "call" and name in self.none_safe:
            return
        state = env.get(name)
        if not state.tracked or state.null not in CONFIDENCE:
            return
        line = getattr(node, "lineno", 0)
        guard_text = (
            "no guard between source and sink"
            if not state.guards
            else "guards on other paths do not cover this one"
        )
        self.evidence.append(
            Evidence(
                rule_id=self.rule_id,
                file=self.filename,
                function=self.current_function,
                source_line=state.source_line,
                source_desc=state.source_desc,
                sink_line=line,
                sink_kind=sink_kind,
                sink_desc=f"{name} dereferenced via {sink_kind}",
                guards=[{"line": guard.line, "kind": guard.kind} for guard in state.guards],
                unguarded_path=(
                    f"{self.current_function}: {state.source_desc} at line {state.source_line} "
                    f"reaches {sink_kind} dereference at line {line}; {guard_text}"
                ),
                confidence=CONFIDENCE[state.null],
                severity="high" if CONFIDENCE[state.null] == "high" else "medium",
            )
        )
