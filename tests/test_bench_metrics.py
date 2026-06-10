"""Tests for BenchMetrics + EventCollector."""
from datetime import datetime
from pathlib import Path

import pytest

from hellhound.bench.metrics import BenchMetrics, EventCollector
from hellhound.vault import Vault


def test_event_collector_tallies_tool_calls() -> None:
    coll = EventCollector(steps_cap=80, budget_cap_usd=2.0)
    coll.on_event({"type": "tool.call", "step": 1, "name": "execute", "args": {}})
    coll.on_event({"type": "tool.call", "step": 2, "name": "http", "args": {}})
    coll.on_event({"type": "tool.call", "step": 3, "name": "execute", "args": {}})
    coll.on_event({"type": "budget.spent", "step": 3, "total_usd": 0.42})
    coll.on_event({"type": "session.end", "step": 3, "reason": "completed"})
    m: BenchMetrics = coll.finalize(vault=None, started_at=datetime(2026, 5, 12, 20, 0))
    assert m.total_tool_calls == 3
    assert m.raw_tool_counter == {"execute": 2, "http": 1}
    assert m.top_tools[0] == ("execute", 2)
    assert m.budget_spent_usd == 0.42
    assert m.steps_used == 3   # max step seen on event stream


def test_event_collector_engine_step_rate() -> None:
    coll = EventCollector(steps_cap=80, budget_cap_usd=2.0)
    # 2 of the 5 tool calls are engine-steps (ad_anonymous_enum_cascade
    # and esc8_relay_chain are registered in the global _REGISTRY).
    coll.on_event({"type": "tool.call", "step": 1, "name": "ad_anonymous_enum_cascade", "args": {}})
    coll.on_event({"type": "tool.call", "step": 2, "name": "execute", "args": {}})
    coll.on_event({"type": "tool.call", "step": 3, "name": "esc8_relay_chain", "args": {}})
    coll.on_event({"type": "tool.call", "step": 4, "name": "http", "args": {}})
    coll.on_event({"type": "tool.call", "step": 5, "name": "read_note", "args": {}})
    m = coll.finalize(vault=None, started_at=datetime(2026, 5, 12, 20, 0))
    assert m.engine_step_invocations == 2
    assert m.total_tool_calls == 5
    assert m.engine_step_rate == pytest.approx(0.4)


def test_event_collector_counts_findings_from_vault(tmp_path: Path) -> None:
    coll = EventCollector(steps_cap=80, budget_cap_usd=2.0)
    vault = Vault(tmp_path)
    # Seed 3 findings: 2 confirmed, 1 candidate
    for i, status in enumerate(["confirmed", "confirmed", "candidate"], start=1):
        body = (
            "---\n"
            f"id: F-{i:03d}\n"
            f"title: T{i}\n"
            "host: 10.10.10.10\n"
            "port: 443\n"
            "cvss: 7.5\n"
            f"status: {status}\n"
            "evidence:\n"
            "  - kind: observation\n"
            "    text: probe\n"
            "---\n"
        )
        (tmp_path / "findings").mkdir(exist_ok=True)
        (tmp_path / "findings" / f"F-{i:03d}.md").write_text(body)
    m = coll.finalize(vault=vault, started_at=datetime(2026, 5, 12, 20, 0))
    assert m.findings_total == 3
    assert m.findings_confirmed == 2
    assert m.findings_candidate == 1


def test_event_collector_empty_run() -> None:
    coll = EventCollector(steps_cap=80, budget_cap_usd=2.0)
    m = coll.finalize(vault=None, started_at=datetime(2026, 5, 12, 20, 0))
    assert m.total_tool_calls == 0
    assert m.engine_step_rate == 0.0
    assert m.budget_spent_usd == 0.0
    assert m.top_tools == []
    assert m.steps_used == 0
