"""Tests for the recall_past_attacks tool dispatch."""
import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from hellhound.agent.tools import dispatch_tool
from hellhound.audit import AuditLog
from hellhound.config import Scope
from hellhound.guards import ScopeGuard
from hellhound.lessons import Lesson, LessonSignature
from hellhound.lessons.store import write_lesson
from hellhound.vault import Vault


def _seed_lesson(path: Path, id_: str, stack: tuple[str, ...]) -> None:
    write_lesson(path, Lesson(
        id=id_, engagement=f"eng-{id_}",
        signature=LessonSignature(tech_stack=stack, ports=(80,), outcome="root"),
        chain=f"chain {id_}", key_steps=(f"step-{id_}",),
        ts="2026-01-01T00:00:00Z",
    ))


def test_recall_returns_matches_in_payload(
    tmp_vault: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    lessons_path = tmp_vault.parent / "lessons.jsonl"
    _seed_lesson(lessons_path, "L-001", ("Jetty", "pac4j-jwt 6.0"))
    _seed_lesson(lessons_path, "L-002", ("apache",))
    monkeypatch.setattr(
        "hellhound.agent.tool_helpers._lessons_path_for", lambda: lessons_path,
    )

    sandbox = MagicMock()
    sandbox._sessions = {}
    sandbox._listeners = {}
    scope = ScopeGuard(Scope(domains=[], ips=[], excluded=[]))
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")

    content, is_error = dispatch_tool(
        "recall_past_attacks",
        {"tech_stack": ["Jetty", "pac4j-jwt 6.0.3", "OpenSSH 8.2p1"]},
        vault=Vault(tmp_vault), sandbox=sandbox,
        scope_guard=scope, audit=audit,
    )
    assert is_error is False
    payload = json.loads(content)
    assert "matches" in payload
    ids = [m["lesson_id"] for m in payload["matches"]]
    assert "L-001" in ids
    assert "L-002" not in ids  # below threshold


def test_recall_missing_tech_stack_arg_returns_error(
    tmp_vault: Path,
) -> None:
    sandbox = MagicMock()
    sandbox._sessions = {}
    sandbox._listeners = {}
    scope = ScopeGuard(Scope(domains=[], ips=[], excluded=[]))
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")

    content, is_error = dispatch_tool(
        "recall_past_attacks", {},
        vault=Vault(tmp_vault), sandbox=sandbox,
        scope_guard=scope, audit=audit,
    )
    assert is_error is True
    assert "tech_stack" in content


def test_recall_empty_store_returns_empty_matches(
    tmp_vault: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    nonexistent = tmp_vault.parent / "nonexistent.jsonl"
    monkeypatch.setattr(
        "hellhound.agent.tool_helpers._lessons_path_for", lambda: nonexistent,
    )
    sandbox = MagicMock()
    sandbox._sessions = {}
    sandbox._listeners = {}
    scope = ScopeGuard(Scope(domains=[], ips=[], excluded=[]))
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")

    content, is_error = dispatch_tool(
        "recall_past_attacks", {"tech_stack": ["Jetty"]},
        vault=Vault(tmp_vault), sandbox=sandbox,
        scope_guard=scope, audit=audit,
    )
    assert is_error is False
    payload = json.loads(content)
    assert payload["matches"] == []
