import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "secure-code-review" / "scripts"))

from analyzer.summary import function_summaries, is_optional_annotation  # noqa: E402


def annotation(source: str) -> ast.expr:
    return ast.parse(source, mode="eval").body


class OptionalAnnotationTest(unittest.TestCase):
    def test_optional_subscript(self):
        self.assertTrue(is_optional_annotation(annotation("Optional[str]")))
        self.assertTrue(is_optional_annotation(annotation("typing.Optional[str]")))

    def test_pipe_none(self):
        self.assertTrue(is_optional_annotation(annotation("str | None")))
        self.assertTrue(is_optional_annotation(annotation("None | str")))
        self.assertTrue(is_optional_annotation(annotation("int | str | None")))

    def test_non_optional(self):
        self.assertFalse(is_optional_annotation(annotation("str")))
        self.assertFalse(is_optional_annotation(annotation("list[str]")))
        self.assertFalse(is_optional_annotation(None))


class FunctionSummariesTest(unittest.TestCase):
    def summaries(self, source: str):
        return function_summaries(ast.parse(source))

    def test_annotated_optional_return(self):
        result = self.summaries(
            "def probe(key) -> str | None:\n    return key\n"
        )
        self.assertTrue(result["probe"])

    def test_return_none_and_bare_return(self):
        result = self.summaries(
            "def a(flag):\n"
            "    if flag:\n"
            "        return None\n"
            "    return 'v'\n"
            "def b(flag):\n"
            "    if flag:\n"
            "        return\n"
            "    return 'v'\n"
        )
        self.assertTrue(result["a"])
        self.assertTrue(result["b"])

    def test_always_returns_value(self):
        result = self.summaries(
            "def c(flag):\n"
            "    if flag:\n"
            "        return 1\n"
            "    return 2\n"
        )
        self.assertFalse(result["c"])

    def test_qualified_names_for_methods_and_nested(self):
        result = self.summaries(
            "class Store:\n"
            "    def fetch(self, key):\n"
            "        return None\n"
            "def outer():\n"
            "    def inner():\n"
            "        return None\n"
            "    return inner\n"
        )
        self.assertTrue(result["Store.fetch"])
        self.assertTrue(result["outer.inner"])
        self.assertFalse(result["outer"])

    def test_decorated_functions_are_excluded(self):
        result = self.summaries(
            "@memoize\n"
            "def cached(key):\n"
            "    return None\n"
        )
        self.assertNotIn("cached", result)


if __name__ == "__main__":
    unittest.main()
