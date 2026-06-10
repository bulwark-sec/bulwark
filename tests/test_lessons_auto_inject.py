"""Tests for the Host-write auto-inject of past-attack lessons."""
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
        signature=LessonSignature(tech_stack=stack, ports=(8080,), outcome="root"),
        chain=f"chain for {id_}: do X then Y",
        key_steps=(f"step-{id_}-1",),
        ts="2026-01-01T00:00:00Z",
    ))


def _ctx(tmp_vault: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, MagicMock, ScopeGuard, AuditLog]:
    """Build dispatch deps + a sandbox with idempotency state."""
    lessons_path = tmp_vault.parent / "lessons.jsonl"
    monkeypatch.setattr(
        "hellhound.agent.tool_helpers._lessons_path_for", lambda: lessons_path,
    )
    sandbox = MagicMock()
    sandbox._sessions = {}
    sandbox._listeners = {}
    sandbox._lessons_auto_inject_stacks = set()  # initial state (per-stack dedup)
    scope = ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32", "5.6.7.8/32"], excluded=[]))
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    return lessons_path, sandbox, scope, audit


def test_host_write_with_tech_stack_appends_past_attack_block(
    tmp_vault: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    lessons_path, sandbox, scope, audit = _ctx(tmp_vault, monkeypatch)
    _seed_lesson(lessons_path, "L-001", ("Jetty", "pac4j-jwt 6.0"))

    args = {
        "path": "hosts/1.2.3.4.md",
        "kind": "host",
        "frontmatter": {
            "hostname": "h1",
            "ip": "1.2.3.4",
            "alive": True,
            "tech_stack": ["Jetty", "pac4j-jwt 6.0.3", "OpenSSH 8.2p1"],
        },
        "body": "# host 1.2.3.4\n",
    }
    content, is_error = dispatch_tool(
        "write_note", args,
        vault=Vault(tmp_vault), sandbox=sandbox,
        scope_guard=scope, audit=audit,
    )
    assert is_error is False
    assert "PAST-ATTACK MEMORY" in content
    assert "L-001" in content
    # The recalled stack is now tracked for per-stack dedup
    assert len(sandbox._lessons_auto_inject_stacks) == 1


def test_host_write_with_no_matches_does_not_append_block(
    tmp_vault: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    lessons_path, sandbox, scope, audit = _ctx(tmp_vault, monkeypatch)
    _seed_lesson(lessons_path, "L-001", ("apache",))  # totally different stack

    args = {
        "path": "hosts/1.2.3.4.md",
        "kind": "host",
        "frontmatter": {
            "hostname": "h1", "ip": "1.2.3.4", "alive": True, "tech_stack": ["Jetty"],
        },
        "body": "x",
    }
    content, _is_error = dispatch_tool(
        "write_note", args, vault=Vault(tmp_vault),
        sandbox=sandbox, scope_guard=scope, audit=audit,
    )
    assert "PAST-ATTACK MEMORY" not in content
    # No stack tracked since nothing was injected (a no-match stack stays
    # re-queryable in case matching lessons land later in the session).
    assert sandbox._lessons_auto_inject_stacks == set()


def test_host_write_without_tech_stack_does_not_inject(
    tmp_vault: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    lessons_path, sandbox, scope, audit = _ctx(tmp_vault, monkeypatch)
    _seed_lesson(lessons_path, "L-001", ("Jetty",))

    args = {
        "path": "hosts/1.2.3.4.md",
        "kind": "host",
        "frontmatter": {"hostname": "h1", "ip": "1.2.3.4", "alive": True, "tech_stack": []},
        "body": "x",
    }
    content, _ = dispatch_tool(
        "write_note", args, vault=Vault(tmp_vault),
        sandbox=sandbox, scope_guard=scope, audit=audit,
    )
    assert "PAST-ATTACK MEMORY" not in content


def test_auto_inject_idempotent_per_engagement(
    tmp_vault: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Second Host write with non-empty stack: no second injection."""
    lessons_path, sandbox, scope, audit = _ctx(tmp_vault, monkeypatch)
    _seed_lesson(lessons_path, "L-001", ("Jetty",))

    args1 = {
        "path": "hosts/1.2.3.4.md", "kind": "host",
        "frontmatter": {"hostname": "h1", "ip": "1.2.3.4", "alive": True, "tech_stack": ["Jetty"]},
        "body": "x",
    }
    args2 = {
        "path": "hosts/5.6.7.8.md", "kind": "host",
        "frontmatter": {"hostname": "h2", "ip": "5.6.7.8", "alive": True, "tech_stack": ["Jetty"]},
        "body": "y",
    }

    content1, _ = dispatch_tool("write_note", args1, vault=Vault(tmp_vault),
                                 sandbox=sandbox, scope_guard=scope, audit=audit)
    content2, _ = dispatch_tool("write_note", args2, vault=Vault(tmp_vault),
                                 sandbox=sandbox, scope_guard=scope, audit=audit)
    assert "PAST-ATTACK MEMORY" in content1
    assert "PAST-ATTACK MEMORY" not in content2


def test_auto_inject_fires_for_each_distinct_stack(
    tmp_vault: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Multi-host / AD: a second host with a DIFFERENT stack re-fires recall.

    The old once-per-session boolean starved every host after the first; now
    each distinct stack gets its own lessons (and its own audit event)."""
    lessons_path, sandbox, scope, audit = _ctx(tmp_vault, monkeypatch)
    _seed_lesson(lessons_path, "L-001", ("Jetty",))
    _seed_lesson(lessons_path, "L-002", ("apache",))

    web = {
        "path": "hosts/1.2.3.4.md", "kind": "host",
        "frontmatter": {"hostname": "web", "ip": "1.2.3.4", "alive": True, "tech_stack": ["Jetty"]},
        "body": "x",
    }
    dc = {
        "path": "hosts/5.6.7.8.md", "kind": "host",
        "frontmatter": {"hostname": "dc", "ip": "5.6.7.8", "alive": True, "tech_stack": ["apache"]},
        "body": "y",
    }
    c1, _ = dispatch_tool("write_note", web, vault=Vault(tmp_vault),
                          sandbox=sandbox, scope_guard=scope, audit=audit)
    c2, _ = dispatch_tool("write_note", dc, vault=Vault(tmp_vault),
                          sandbox=sandbox, scope_guard=scope, audit=audit)

    # Each host recalls the lesson matching ITS stack — not the other's.
    assert "L-001" in c1 and "L-002" not in c1
    assert "L-002" in c2 and "L-001" not in c2
    assert len(sandbox._lessons_auto_inject_stacks) == 2

    # Both recalls are visible in the audit trail.
    events = [
        json.loads(line)
        for line in (tmp_vault.parent / "audit.jsonl").read_text().splitlines()
        if line.strip()
    ]
    recalls = [e for e in events if e.get("event") == "auto.recall_lessons"]
    assert len(recalls) == 2
