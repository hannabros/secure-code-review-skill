"""Single-traversal analysis entry point with per-node checker dispatch."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from .cfg import FunctionFlow
from .checkers.api_misuse import ApiMisuseChecker
from .checkers.debug_code import DebugCodeChecker
from .checkers.exception_handler import ExceptionChecker
from .checkers.null_pointer import NullChecker
from .evidence import Evidence
from .state import VarState
from .summary import function_summaries

CHECKER_CLASSES = {"null-pointer-dereference": NullChecker}

# Structural checkers do not use the null-state lattice. They receive each
# scope's AST node once and walk it themselves.
STRUCTURAL_CHECKER_CLASSES = (ExceptionChecker, DebugCodeChecker, ApiMisuseChecker)


@dataclass
class AnalysisResult:
    evidence: list[Evidence] = field(default_factory=list)
    # Guide-shape hits with no semantic proof (broad except that re-raises,
    # debug output without secrets). Always advisory, never a finding.
    syntactic: list[Evidence] = field(default_factory=list)
    functions: list[dict] = field(default_factory=list)
    parse_error: str | None = None


class _MultiChecker:
    """Fans checker-protocol callbacks out to every active checker."""

    def __init__(self, checkers):
        self.checkers = checkers

    def state_for_value(self, node, env):
        for checker in self.checkers:
            state = checker.state_for_value(node, env)
            if state.tracked or state.null.value != "unknown":
                return state
        return VarState()

    def check_sink(self, node, env, sink_kind, name):
        for checker in self.checkers:
            checker.check_sink(node, env, sink_kind, name)


def imported_modules(tree: ast.Module) -> set[str]:
    """Local names bound by import statements anywhere in the file.

    A call on one of these is a library API call, not a mapping or query lookup.
    """
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name != "*":
                    names.add(alias.asname or alias.name)
    return names


def compiled_patterns(tree: ast.Module) -> set[str]:
    """Names the file binds to `re.compile(...)`, at any depth.

    Only these make `.search()` / `.match()` a Match-or-None source; the same
    method names on a search client or query builder never return None.
    """
    names: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)) or not isinstance(node.value, ast.Call):
            continue
        func = node.value.func
        if not (isinstance(func, ast.Attribute) and func.attr == "compile"):
            continue
        if not (isinstance(func.value, ast.Name) and func.value.id in {"re", "regex"}):
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        names.update(target.id for target in targets if isinstance(target, ast.Name))
    return names


def local_classes(tree: ast.Module) -> set[str]:
    """Class names defined anywhere in the file, including inside functions."""
    return {node.name for node in ast.walk(tree) if isinstance(node, ast.ClassDef)}


def _scopes(tree: ast.Module):
    yield "<module>", tree

    def visit(parent, prefix):
        # Recurse through every statement so a def nested inside if/with/try
        # blocks is a scope of its own, not an invisible corner of its parent.
        for node in ast.iter_child_nodes(parent):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qualname = f"{prefix}{node.name}"
                yield qualname, node
                yield from visit(node, f"{qualname}.")
            elif isinstance(node, ast.ClassDef):
                yield from visit(node, f"{prefix}{node.name}.")
            else:
                yield from visit(node, prefix)

    yield from visit(tree, "")


def applicable_structural(packs: dict[str, dict], cls) -> dict[str, dict]:
    """Packs this structural checker owns that apply to Python."""
    return {
        rule_id: packs[rule_id]
        for rule_id in cls.RULE_IDS
        if rule_id in packs and "python" in packs[rule_id]["applies_to"]["languages"]
    }


def analyze_source(source: str, filename: str, packs: dict[str, dict]) -> AnalysisResult:
    result = AnalysisResult()
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        result.parse_error = str(exc)
        return result
    applicable = {
        rule_id: pack
        for rule_id, pack in packs.items()
        if "python" in pack["applies_to"]["languages"] and rule_id in CHECKER_CLASSES
    }
    summaries = function_summaries(tree)
    modules = imported_modules(tree)
    classes = local_classes(tree)
    patterns = compiled_patterns(tree)
    checkers = [
        CHECKER_CLASSES[rule_id](pack, filename, summaries, modules, classes, patterns)
        for rule_id, pack in sorted(applicable.items())
    ]
    structural = [
        cls(applicable_structural(packs, cls), filename, tree)
        for cls in STRUCTURAL_CHECKER_CLASSES
        if applicable_structural(packs, cls)
    ]
    for qualname, node in _scopes(tree):
        end_line = max(
            (getattr(item, "end_lineno", getattr(item, "lineno", 1)) or 1 for item in ast.walk(node)),
            default=1,
        )
        result.functions.append({
            "qualname": qualname,
            "start_line": getattr(node, "lineno", 1),
            "end_line": end_line,
        })
        for checker in structural:
            checker.check_scope(qualname, node)
        if not checkers:
            continue
        envs = [checker.enter_function(qualname, node) for checker in checkers]
        merged = envs[0]
        for env in envs[1:]:
            merged.vars.update(env.vars)
        flow = FunctionFlow(_MultiChecker(checkers))
        flow.run(node.body, merged)
    for checker in structural:
        result.evidence.extend(checker.evidence)
        result.syntactic.extend(checker.syntactic)
    for checker in checkers:
        result.evidence.extend(checker.evidence)
    result.evidence.sort(key=lambda item: (item.file, item.sink_line, item.rule_id, item.source_line))
    return result


def analyze_file(path: Path | str, packs: dict[str, dict]) -> AnalysisResult:
    path = Path(path)
    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        result = AnalysisResult()
        result.parse_error = str(exc)
        return result
    return analyze_source(source, str(path), packs)
