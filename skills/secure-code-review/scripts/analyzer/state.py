"""Per-variable null lattice and flow environments."""

from __future__ import annotations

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

    def copy(self) -> "Env":
        return Env(dict(self.vars), self.reachable)

    def get(self, name: str) -> VarState:
        return self.vars.get(name, VarState())

    def set(self, name: str, state: VarState) -> None:
        self.vars[name] = state

    @staticmethod
    def join(a: "Env", b: "Env") -> "Env":
        if not a.reachable:
            return b.copy()
        if not b.reachable:
            return a.copy()
        out = Env()
        for name in set(a.vars) | set(b.vars):
            sa, sb = a.get(name), b.get(name)
            null = join_null(sa.null, sb.null)
            keeper = sa if sa.tracked else sb
            guards = tuple(dict.fromkeys(sa.guards + sb.guards))
            out.vars[name] = VarState(null, keeper.source_line, keeper.source_desc, guards)
        return out
