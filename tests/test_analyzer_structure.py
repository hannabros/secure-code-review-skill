import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "secure-code-review" / "scripts"))

from analyzer.structure import (  # noqa: E402
    exit_paths,
    handler_breadth,
    iter_scope_nodes,
    worst_exit,
)


def handler_of(source: str) -> ast.ExceptHandler:
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            return node
    raise AssertionError("no handler in source")


class ExitPathTest(unittest.TestCase):
    def test_reraise_is_fail_closed(self):
        handler = handler_of(
            "def f():\n"
            "    try:\n"
            "        g()\n"
            "    except Exception as e:\n"
            "        log(e)\n"
            "        raise\n"
        )
        paths = exit_paths(handler)
        self.assertEqual([p.exit_class for p in paths], ["fail-closed"])
        self.assertEqual(paths[0].kind, "raise")

    def test_return_true_is_fail_open(self):
        handler = handler_of(
            "def f():\n"
            "    try:\n"
            "        g()\n"
            "    except Exception:\n"
            "        return True\n"
        )
        paths = exit_paths(handler)
        self.assertEqual(paths[0].exit_class, "fail-open")
        self.assertEqual(paths[0].detail, "success-literal")

    def test_return_empty_container_is_fail_open(self):
        handler = handler_of(
            "def f():\n"
            "    try:\n"
            "        g()\n"
            "    except Exception:\n"
            "        return {}\n"
        )
        self.assertEqual(exit_paths(handler)[0].detail, "empty-container")

    def test_return_constructor_call_is_fail_open(self):
        handler = handler_of(
            "def f():\n"
            "    try:\n"
            "        g()\n"
            "    except Exception:\n"
            "        return Config()\n"
        )
        self.assertEqual(exit_paths(handler)[0].detail, "constructed-default")

    def test_return_none_is_ambiguous(self):
        for body in ("return None", "return"):
            handler = handler_of(
                "def f():\n    try:\n        g()\n    except Exception:\n        " + body + "\n"
            )
            self.assertEqual(exit_paths(handler)[0].exit_class, "ambiguous", body)

    def test_pass_is_swallow(self):
        handler = handler_of(
            "def f():\n    try:\n        g()\n    except Exception:\n        pass\n"
        )
        path = exit_paths(handler)[0]
        self.assertEqual((path.exit_class, path.kind), ("swallow", "pass"))

    def test_logging_only_handler_falls_through(self):
        handler = handler_of(
            "def f():\n"
            "    try:\n"
            "        g()\n"
            "    except Exception as e:\n"
            "        log(e)\n"
        )
        path = exit_paths(handler)[0]
        self.assertEqual((path.exit_class, path.kind), ("swallow", "fallthrough"))

    def test_process_exit_is_fail_closed(self):
        handler = handler_of(
            "def f():\n    try:\n        g()\n    except Exception:\n        sys.exit(1)\n"
        )
        self.assertEqual(exit_paths(handler)[0].exit_class, "fail-closed")

    def test_branching_handler_reports_every_path(self):
        handler = handler_of(
            "def f():\n"
            "    try:\n"
            "        g()\n"
            "    except Exception:\n"
            "        if retryable():\n"
            "            return True\n"
            "        raise\n"
        )
        classes = sorted(p.exit_class for p in exit_paths(handler))
        self.assertEqual(classes, ["fail-closed", "fail-open"])

    def test_nested_try_handler_paths_are_collected(self):
        handler = handler_of(
            "def f():\n"
            "    try:\n"
            "        g()\n"
            "    except Exception:\n"
            "        try:\n"
            "            h()\n"
            "        except Exception:\n"
            "            pass\n"
            "        return data\n"
        )
        classes = sorted(p.exit_class for p in exit_paths(handler))
        self.assertEqual(classes, ["fail-open", "swallow"])

    def test_worst_exit_prefers_fail_open(self):
        handler = handler_of(
            "def f():\n"
            "    try:\n"
            "        g()\n"
            "    except Exception:\n"
            "        if a():\n"
            "            return {}\n"
            "        raise\n"
        )
        self.assertEqual(worst_exit(exit_paths(handler)).exit_class, "fail-open")

    def test_worst_exit_of_empty_is_none(self):
        self.assertIsNone(worst_exit([]))


class BreadthTest(unittest.TestCase):
    def test_breadth_classes(self):
        cases = {
            "except:": "bare",
            "except Exception:": "broad",
            "except BaseException:": "broad",
            "except (ValueError, Exception):": "broad",
            "except ValueError:": "narrow",
            "except (OSError, ValueError):": "narrow",
            "except json.JSONDecodeError:": "narrow",
        }
        for clause, expected in cases.items():
            handler = handler_of(
                "def f():\n    try:\n        g()\n    " + clause + "\n        pass\n"
            )
            self.assertEqual(handler_breadth(handler), expected, clause)


class ScopeNodeTest(unittest.TestCase):
    def test_nested_function_bodies_are_excluded(self):
        tree = ast.parse(
            "def outer():\n"
            "    try:\n"
            "        a()\n"
            "    except Exception:\n"
            "        pass\n"
            "    def inner():\n"
            "        try:\n"
            "            b()\n"
            "        except Exception:\n"
            "            pass\n"
        )
        outer = tree.body[0]
        handlers = [n for n in iter_scope_nodes(outer) if isinstance(n, ast.ExceptHandler)]
        self.assertEqual(len(handlers), 1)

    def test_module_scope_excludes_function_bodies(self):
        tree = ast.parse(
            "try:\n"
            "    a()\n"
            "except Exception:\n"
            "    pass\n"
            "def f():\n"
            "    try:\n"
            "        b()\n"
            "    except Exception:\n"
            "        pass\n"
        )
        handlers = [n for n in iter_scope_nodes(tree) if isinstance(n, ast.ExceptHandler)]
        self.assertEqual(len(handlers), 1)

    def test_class_body_is_traversed_but_methods_are_not(self):
        tree = ast.parse(
            "class C:\n"
            "    try:\n"
            "        VALUE = compute()\n"
            "    except Exception:\n"
            "        VALUE = None\n"
            "\n"
            "    def m(self):\n"
            "        try:\n"
            "            self.go()\n"
            "        except Exception:\n"
            "            pass\n"
        )
        handlers = [n for n in iter_scope_nodes(tree) if isinstance(n, ast.ExceptHandler)]
        self.assertEqual(len(handlers), 1)
        self.assertEqual(handlers[0].lineno, 4)


class EvidenceFieldTest(unittest.TestCase):
    def test_evidence_dict_carries_severity_and_verdict_hint(self):
        from analyzer.evidence import Evidence

        item = Evidence(
            rule_id="r",
            file="f.py",
            function="g",
            source_line=1,
            source_desc="s",
            sink_line=2,
            sink_kind="return",
            sink_desc="k",
            severity="high",
            verdict_hint="advisory",
        )
        payload = item.to_dict()
        self.assertEqual(payload["severity"], "high")
        self.assertEqual(payload["verdict_hint"], "advisory")

    def test_evidence_defaults(self):
        from analyzer.evidence import Evidence

        item = Evidence(
            rule_id="r", file="f.py", function="g", source_line=1,
            source_desc="s", sink_line=2, sink_kind="attribute", sink_desc="k",
        )
        self.assertEqual(item.severity, "medium")
        self.assertEqual(item.verdict_hint, "confirmed")


if __name__ == "__main__":
    unittest.main()
