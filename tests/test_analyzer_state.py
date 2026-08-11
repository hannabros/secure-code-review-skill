import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "secure-code-review" / "scripts"))

from analyzer.state import Env, Guard, Null, VarState, join_null  # noqa: E402


class JoinNullTest(unittest.TestCase):
    def test_join_is_commutative_and_idempotent(self):
        states = list(Null)
        for a in states:
            self.assertIs(join_null(a, a), a)
            for b in states:
                self.assertIs(join_null(a, b), join_null(b, a))

    def test_join_table(self):
        self.assertIs(join_null(Null.NONE, Null.NOT_NONE), Null.MAYBE_NONE)
        self.assertIs(join_null(Null.MAYBE_NONE, Null.NOT_NONE), Null.MAYBE_NONE)
        self.assertIs(join_null(Null.NONE, Null.UNKNOWN), Null.MAYBE_NONE)
        self.assertIs(join_null(Null.MAYBE_NONE, Null.UNKNOWN), Null.MAYBE_NONE)
        self.assertIs(join_null(Null.NOT_NONE, Null.UNKNOWN), Null.UNKNOWN)


class EnvTest(unittest.TestCase):
    def test_get_defaults_to_untracked_unknown(self):
        env = Env()
        state = env.get("missing")
        self.assertIs(state.null, Null.UNKNOWN)
        self.assertFalse(state.tracked)

    def test_tracked_requires_source_line(self):
        self.assertTrue(VarState(Null.MAYBE_NONE, 3, "x.get()").tracked)
        self.assertFalse(VarState(Null.MAYBE_NONE).tracked)

    def test_copy_is_independent(self):
        env = Env()
        env.set("x", VarState(Null.NONE, 1, "None literal"))
        clone = env.copy()
        clone.set("x", VarState(Null.NOT_NONE, 1, "None literal"))
        self.assertIs(env.get("x").null, Null.NONE)

    def test_join_merges_variable_states(self):
        left, right = Env(), Env()
        left.set("x", VarState(Null.NOT_NONE, 2, "guarded"))
        right.set("x", VarState(Null.MAYBE_NONE, 2, "d.get"))
        joined = Env.join(left, right)
        self.assertIs(joined.get("x").null, Null.MAYBE_NONE)
        self.assertEqual(joined.get("x").source_line, 2)

    def test_join_skips_unreachable_side(self):
        live, dead = Env(), Env()
        live.set("x", VarState(Null.NOT_NONE, 4, "guarded"))
        dead.set("x", VarState(Null.NONE, 4, "guarded"))
        dead.reachable = False
        joined = Env.join(live, dead)
        self.assertIs(joined.get("x").null, Null.NOT_NONE)
        self.assertTrue(joined.reachable)

    def test_join_unions_guards(self):
        left, right = Env(), Env()
        left.set("x", VarState(Null.NOT_NONE, 1, "s", (Guard(3, "is-not-none"),)))
        right.set("x", VarState(Null.NOT_NONE, 1, "s", (Guard(5, "truthiness"),)))
        joined = Env.join(left, right)
        self.assertEqual(
            {guard.kind for guard in joined.get("x").guards},
            {"is-not-none", "truthiness"},
        )


if __name__ == "__main__":
    unittest.main()
