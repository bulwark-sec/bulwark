"""Lesson + LessonSignature value objects.

A Lesson captures one successful attack chain from a past engagement,
keyed by a tech-stack signature so future engagements with overlapping
stacks can recall it.
"""
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class LessonSignature:
    """The tech-stack fingerprint used to match past against current targets."""

    tech_stack: tuple[str, ...]
    ports: tuple[int, ...]
    outcome: str  # e.g. "user.txt + root.txt", "domain admin", "secret obtained"


@dataclass(frozen=True)
class Lesson:
    """One past attack chain, retrievable when a new target's stack overlaps."""

    id: str           # L-NNN sequential, assigned at commit time
    engagement: str   # source engagement directory name
    signature: LessonSignature
    chain: str        # 1-paragraph narrative
    key_steps: tuple[str, ...]
    ts: str           # ISO-8601 UTC timestamp

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        # Preserve tuples as lists for JSON compatibility
        d["signature"]["tech_stack"] = list(self.signature.tech_stack)
        d["signature"]["ports"] = list(self.signature.ports)
        d["key_steps"] = list(self.key_steps)
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Lesson":
        sig_data = data["signature"]
        sig = LessonSignature(
            tech_stack=tuple(sig_data["tech_stack"]),
            ports=tuple(sig_data["ports"]),
            outcome=sig_data["outcome"],
        )
        return cls(
            id=data["id"],
            engagement=data["engagement"],
            signature=sig,
            chain=data["chain"],
            key_steps=tuple(data["key_steps"]),
            ts=data["ts"],
        )
