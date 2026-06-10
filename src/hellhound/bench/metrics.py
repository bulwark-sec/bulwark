"""BenchMetrics + EventCollector — drain AgentLoop events into a structured row."""
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from hellhound.agent.engine_steps import _REGISTRY
from hellhound.vault import Vault
from hellhound.vault.schema import Finding


@dataclass
class BenchMetrics:
    started_at: datetime
    ended_at: datetime
    elapsed_s: float
    steps_used: int
    steps_cap: int
    budget_spent_usd: float
    budget_cap_usd: float
    findings_total: int
    findings_confirmed: int
    findings_candidate: int
    engine_step_invocations: int
    total_tool_calls: int
    engine_step_rate: float
    top_tools: list[tuple[str, int]]
    raw_tool_counter: dict[str, int] = field(default_factory=dict)


class EventCollector:
    """Subscribed to AgentLoop.on_event; tallies tool calls + budget.

    finalize() reads the vault to count findings (since the event stream
    does not carry per-finding status info — the agent writes notes and
    the count is determined at the end).
    """

    def __init__(self, *, steps_cap: int, budget_cap_usd: float) -> None:
        self.steps_cap = steps_cap
        self.budget_cap_usd = budget_cap_usd
        self._tool_counter: Counter[str] = Counter()
        self._budget_spent: float = 0.0
        self._max_step_seen: int = 0
        self._engine_step_names = frozenset(_REGISTRY.keys())

    def on_event(self, event: dict[str, Any]) -> None:
        # Every AgentLoop event carries a `step` field; track the max
        # so finalize() can report steps_used without poking at
        # AgentLoop._stats from the outside.
        step = event.get("step")
        if isinstance(step, int) and step > self._max_step_seen:
            self._max_step_seen = step
        et = event.get("type")
        if et == "tool.call":
            name = event.get("name", "")
            if name:
                self._tool_counter[name] += 1
        elif et == "budget.spent":
            total = event.get("total_usd")
            if isinstance(total, int | float):
                self._budget_spent = float(total)

    def finalize(
        self,
        *,
        vault: Vault | None,
        started_at: datetime,
    ) -> BenchMetrics:
        # Tolerate naive `started_at` by assuming UTC — keeps the public
        # surface forgiving for callers that pass `datetime.utcnow()` or
        # constructed-naive timestamps. `ended_at` is always tz-aware.
        if started_at.tzinfo is None:
            started_at = started_at.replace(tzinfo=UTC)
        ended_at = datetime.now(UTC)
        elapsed = (ended_at - started_at).total_seconds()
        total = sum(self._tool_counter.values())
        engine = sum(c for n, c in self._tool_counter.items() if n in self._engine_step_names)
        top = self._tool_counter.most_common(5)
        rate = (engine / total) if total else 0.0

        findings_total = findings_confirmed = findings_candidate = 0
        if vault is not None:
            findings_total, findings_confirmed, findings_candidate = _count_findings(vault)

        return BenchMetrics(
            started_at=started_at,
            ended_at=ended_at,
            elapsed_s=elapsed,
            steps_used=self._max_step_seen,
            steps_cap=self.steps_cap,
            budget_spent_usd=self._budget_spent,
            budget_cap_usd=self.budget_cap_usd,
            findings_total=findings_total,
            findings_confirmed=findings_confirmed,
            findings_candidate=findings_candidate,
            engine_step_invocations=engine,
            total_tool_calls=total,
            engine_step_rate=rate,
            top_tools=top,
            raw_tool_counter=dict(self._tool_counter),
        )


def _count_findings(vault: Vault) -> tuple[int, int, int]:
    findings_dir = vault.root / "findings"
    if not findings_dir.exists():
        return 0, 0, 0
    total = confirmed = candidate = 0
    for md in findings_dir.glob("*.md"):
        try:
            f, _body = vault.read_note(f"findings/{md.name}", Finding)
        except (FileNotFoundError, ValueError):
            continue
        total += 1
        if f.status == "confirmed":
            confirmed += 1
        elif f.status == "candidate":
            candidate += 1
    return total, confirmed, candidate
