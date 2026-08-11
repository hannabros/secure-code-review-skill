import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "secure-code-review" / "scripts"))

from analyzer.conditions import refine  # noqa: E402
from analyzer.state import Env, Null, VarState  # noqa: E402


def parse_test(expression: str) -> ast.expr:
    return ast.parse(expression, mode="eval").body


def maybe_env(*names: str) -> Env:
    env = Env()
    for name in names:
        env.set(name, VarState(Null.MAYBE_NONE, 1, f"{name} source"))
    return env


class RefineTest(unittest.TestCase):
    def test_truthiness_true_branch_narrows(self):
        env = refine(maybe_env("x"), parse_test("x"), True)
        self.assertIs(env.get("x").null, Null.NOT_NONE)
        self.assertEqual(env.get("x").guards[-1].kind, "truthiness")

    def test_truthiness_false_branch_keeps_maybe(self):
        env = refine(maybe_env("x"), parse_test("x"), False)
        self.assertIs(env.get("x").null, Null.MAYBE_NONE)

    def test_not_inverts(self):
        env = refine(maybe_env("x"), parse_test("not x"), False)
        self.assertIs(env.get("x").null, Null.NOT_NONE)

    def test_is_none_true_branch(self):
        env = refine(maybe_env("x"), parse_test("x is None"), True)
        self.assertIs(env.get("x").null, Null.NONE)

    def test_is_none_false_branch(self):
        env = refine(maybe_env("x"), parse_test("x is None"), False)
        self.assertIs(env.get("x").null, Null.NOT_NONE)

    def test_is_not_none_true_branch(self):
        env = refine(maybe_env("x"), parse_test("x is not None"), True)
        self.assertIs(env.get("x").null, Null.NOT_NONE)

    def test_is_not_none_false_branch(self):
        env = refine(maybe_env("x"), parse_test("x is not None"), False)
        self.assertIs(env.get("x").null, Null.NONE)

    def test_eq_none_behaves_like_is_none(self):
        env = refine(maybe_env("x"), parse_test("x == None"), True)
        self.assertIs(env.get("x").null, Null.NONE)

    def test_isinstance_true_branch(self):
        env = refine(maybe_env("x"), parse_test("isinstance(x, str)"), True)
        self.assertIs(env.get("x").null, Null.NOT_NONE)
        self.assertEqual(env.get("x").guards[-1].kind, "isinstance")

    def test_hasattr_true_branch_narrows(self):
        env = refine(maybe_env("x"), parse_test("hasattr(x, 'isdigit')"), True)
        self.assertIs(env.get("x").null, Null.NOT_NONE)
        self.assertEqual(env.get("x").guards[-1].kind, "hasattr")

    def test_hasattr_false_branch_keeps_maybe(self):
        env = refine(maybe_env("x"), parse_test("hasattr(x, 'isdigit')"), False)
        self.assertIs(env.get("x").null, Null.MAYBE_NONE)

    def test_hasattr_on_a_dunder_does_not_narrow(self):
        """hasattr(None, '__class__') is True, so dunders prove nothing."""
        env = refine(maybe_env("x"), parse_test("hasattr(x, '__class__')"), True)
        self.assertIs(env.get("x").null, Null.MAYBE_NONE)

    def test_and_true_branch_narrows_all_operands(self):
        env = refine(maybe_env("x", "y"), parse_test("x and y is not None"), True)
        self.assertIs(env.get("x").null, Null.NOT_NONE)
        self.assertIs(env.get("y").null, Null.NOT_NONE)

    def test_and_false_branch_narrows_nothing(self):
        env = refine(maybe_env("x", "y"), parse_test("x and y"), False)
        self.assertIs(env.get("x").null, Null.MAYBE_NONE)
        self.assertIs(env.get("y").null, Null.MAYBE_NONE)

    def test_or_false_branch_narrows_all_operands_falsy(self):
        env = refine(maybe_env("x"), parse_test("x is None or x == 0"), False)
        self.assertIs(env.get("x").null, Null.NOT_NONE)

    def test_or_true_branch_narrows_nothing(self):
        env = refine(maybe_env("x", "y"), parse_test("x or y"), True)
        self.assertIs(env.get("x").null, Null.MAYBE_NONE)

    def test_and_with_isinstance_matches_user_regression(self):
        env = refine(
            maybe_env("blob_name"),
            parse_test("blob_name and isinstance(blob_name, str)"),
            True,
        )
        self.assertIs(env.get("blob_name").null, Null.NOT_NONE)

    def test_walrus_target_narrows_on_true(self):
        env = refine(Env(), parse_test("(m := probe())"), True)
        self.assertIs(env.get("m").null, Null.NOT_NONE)

    def test_walrus_inside_none_compare(self):
        env = refine(maybe_env("m"), parse_test("(m := probe()) is not None"), True)
        self.assertIs(env.get("m").null, Null.NOT_NONE)

    def test_original_env_is_not_mutated(self):
        original = maybe_env("x")
        refine(original, parse_test("x"), True)
        self.assertIs(original.get("x").null, Null.MAYBE_NONE)


if __name__ == "__main__":
    unittest.main()
