"""Machine-verifiable finding evidence emitted by checkers."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Evidence:
    rule_id: str
    file: str
    function: str
    source_line: int
    source_desc: str
    sink_line: int
    sink_kind: str
    sink_desc: str
    guards: list[dict] = field(default_factory=list)
    unguarded_path: str = ""
    confidence: str = "medium"
    severity: str = "medium"
    verdict_hint: str = "confirmed"
    method: str = "python-analyzer"

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "file": self.file,
            "function": self.function,
            "source": {"line": self.source_line, "desc": self.source_desc},
            "sink": {"line": self.sink_line, "kind": self.sink_kind, "desc": self.sink_desc},
            "guards": list(self.guards),
            "unguarded_path": self.unguarded_path,
            "confidence": self.confidence,
            "severity": self.severity,
            "verdict_hint": self.verdict_hint,
            "method": self.method,
        }
