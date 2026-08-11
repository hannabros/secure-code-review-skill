import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "secure-code-review" / "scripts"))

from analyzer.cfg import FunctionFlow  # noqa: E402
from analyzer.state import Env, Null, VarState  # noqa: E402


class StubChecker:
    def __init__(self):
        self.hits = []

    def state_for_value(self, node, env):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "probe":
            return VarState(Null.MAYBE_NONE, node.lineno, "probe()")
        if isinstance(node, ast.Constant) and node.value is None:
            return VarState(Null.NONE, node.lineno, "None literal")
        if isinstance(node, ast.Name):
            return env.get(node.id)
        return VarState()

    def check_sink(self, node, env, sink_kind, name):
        state = env.get(name)
        if state.tracked and state.null in (Null.NONE, Null.MAYBE_NONE):
            self.hits.append((node.lineno, sink_kind, name))


def run_flow(source: str):
    tree = ast.parse(source)
    func = tree.body[0]
    checker = StubChecker()
    FunctionFlow(checker).run(func.body, Env())
    return checker.hits


class FlowTest(unittest.TestCase):
    def test_unguarded_attribute_sink(self):
        hits = run_flow(
            "def f():\n"
            "    x = probe()\n"
            "    return x.value\n"
        )
        self.assertEqual(hits, [(3, "attribute", "x")])

    def test_is_none_raise_guard_clears(self):
        hits = run_flow(
            "def f():\n"
            "    x = probe()\n"
            "    if x is None:\n"
            "        raise ValueError()\n"
            "    return x.value\n"
        )
        self.assertEqual(hits, [])

    def test_truthiness_return_guard_clears(self):
        hits = run_flow(
            "def f():\n"
            "    x = probe()\n"
            "    if not x:\n"
            "        return None\n"
            "    return x.value\n"
        )
        self.assertEqual(hits, [])

    def test_guard_on_wrong_branch_still_flags(self):
        hits = run_flow(
            "def f():\n"
            "    x = probe()\n"
            "    if x is None:\n"
            "        return x.value\n"
            "    return 'known'\n"
        )
        self.assertEqual(hits, [(4, "attribute", "x")])

    def test_partial_guard_rejoins_as_maybe(self):
        hits = run_flow(
            "def f(flag):\n"
            "    x = probe()\n"
            "    if flag:\n"
            "        if x is None:\n"
            "            return None\n"
            "    return x.value\n"
        )
        self.assertEqual(hits, [(6, "attribute", "x")])

    def test_short_circuit_and_expression(self):
        hits = run_flow(
            "def f():\n"
            "    x = probe()\n"
            "    return x and x.upper()\n"
        )
        self.assertEqual(hits, [])

    def test_ifexp_guard(self):
        hits = run_flow(
            "def f():\n"
            "    x = probe()\n"
            "    return x.upper() if x else ''\n"
        )
        self.assertEqual(hits, [])

    def test_assert_guard(self):
        hits = run_flow(
            "def f():\n"
            "    x = probe()\n"
            "    assert x is not None\n"
            "    return x.value\n"
        )
        self.assertEqual(hits, [])

    def test_sink_kinds(self):
        hits = run_flow(
            "def f():\n"
            "    x = probe()\n"
            "    x[0]\n"
            "    x()\n"
            "    x + 1\n"
            "    for item in x:\n"
            "        pass\n"
            "    x.m()\n"
        )
        kinds = [(line, kind) for line, kind, _ in hits]
        self.assertEqual(
            kinds,
            [(3, "subscript"), (4, "call"), (5, "arith"), (6, "iterate"), (8, "method")],
        )

    def test_method_call_reports_once(self):
        hits = run_flow(
            "def f():\n"
            "    x = probe()\n"
            "    x.m()\n"
        )
        self.assertEqual(hits, [(3, "method", "x")])

    def test_reassignment_clears_tracking(self):
        hits = run_flow(
            "def f():\n"
            "    x = probe()\n"
            "    x = rebuild()\n"
            "    return x.value\n"
        )
        self.assertEqual(hits, [])

    def test_try_handler_sees_maybe_state(self):
        hits = run_flow(
            "def f():\n"
            "    x = probe()\n"
            "    try:\n"
            "        x = rebuild()\n"
            "    except RuntimeError:\n"
            "        x.close()\n"
            "    return None\n"
        )
        self.assertEqual(hits, [(6, "method", "x")])

    def test_while_and_walrus(self):
        hits = run_flow(
            "def f():\n"
            "    while (x := probe()) is not None:\n"
            "        x.step()\n"
            "    return None\n"
        )
        self.assertEqual(hits, [])

    def test_nested_function_bodies_are_skipped(self):
        hits = run_flow(
            "def f():\n"
            "    x = probe()\n"
            "    def g():\n"
            "        return x.value\n"
            "    if x is None:\n"
            "        return None\n"
            "    return x.value\n"
        )
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
