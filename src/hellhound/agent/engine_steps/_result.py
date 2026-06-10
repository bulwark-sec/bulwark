"""StepResult — the value object engine-steps return.

Dispatch JSON-serializes a StepResult and returns it to the LLM as the
tool result. Keep the shape stable: the LLM keys on `passed`,
`finding_id`, and `next_hint` to decide what to do next.
"""
from dataclasses import dataclass, field
from typing import Any

from hellhound.vault.schema import Evidence


@dataclass
class StepResult:
    passed: bool
    evidence: list[Evidence] = field(default_factory=list)
    message: str = ""
    finding_id: str | None = None
    next_hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Stable shape for LLM tool-response serialization."""
        return {
            "passed": self.passed,
            "evidence": [e.model_dump() for e in self.evidence],
            "message": self.message,
            "finding_id": self.finding_id,
            "next_hint": self.next_hint,
        }
