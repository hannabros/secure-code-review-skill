"""Per-variable null lattice and flow environments."""

from __future__ import annotations

import ast
import enum
from dataclasses import dataclass, field


class Null(enum.Enum):
    NONE = "none"
    MAYBE_NONE = "maybe_none"
    NOT_NONE = "not_none"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Guard:
    line: int
    kind: str


@dataclass(frozen=True)
class VarState:
    null: Null = Null.UNKNOWN
    source_line: int | None = None
    source_desc: str = ""
    guards: tuple[Guard, ...] = ()

    @property
    def tracked(self) -> bool:
        return self.source_line is not None


def names_in(node: ast.AST) -> set[str]:
    return {item.id for item in ast.walk(node) if isinstance(item, ast.Name)}


def join_null(a: Null, b: Null) -> Null:
    if a is b:
        return a
    if Null.MAYBE_NONE in (a, b):
        return Null.MAYBE_NONE
    if Null.NONE in (a, b):
        # NONE vs NOT_NONE and NONE vs UNKNOWN may both be None on one path.
        return Null.MAYBE_NONE
    return Null.UNKNOWN  # NOT_NONE vs UNKNOWN


@dataclass
class Env:
    vars: dict[str, VarState] = field(default_factory=dict)
    reachable: bool = True
    # Flag name -> the test it was assigned from (`found = row is not None`),
    # so a later `if found:` narrows `row` and not just the flag.
    flags: dict[str, ast.expr] = field(default_factory=dict)

    def copy(self) -> "Env":
        return Env(dict(self.vars), self.reachable, dict(self.flags))

    def get(self, name: str) -> VarState:
        return self.vars.get(name, VarState())

    def set(self, name: str, state: VarState) -> None:
        """Rebind `name`. A flag computed from its old value says nothing now."""
        self.vars[name] = state
        if self.flags:
            self.flags = {
                flag: test
                for flag, test in self.flags.items()
                if flag != name and name not in names_in(test)
            }

    def narrow(self, name: str, state: VarState) -> None:
        """Refine what is known about `name` without rebinding it."""
        self.vars[name] = state

    @staticmethod
    def join(a: "Env", b: "Env") -> "Env":
        if not a.reachable:
            return b.copy()
        if not b.reachable:
            return a.copy()
        out = Env()
        out.flags = {flag: test for flag, test in a.flags.items() if b.flags.get(flag) is test}
        for name in set(a.vars) | set(b.vars):
            sa, sb = a.get(name), b.get(name)
            null = join_null(sa.null, sb.null)
            keeper = sa if sa.tracked else sb
            guards = tuple(dict.fromkeys(sa.guards + sb.guards))
            out.vars[name] = VarState(null, keeper.source_line, keeper.source_desc, guards)
        return out
