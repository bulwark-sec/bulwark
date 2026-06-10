"""End-to-end happy path: seeded lessons → recall → auto-inject works."""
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


def test_e2e_seed_then_recall_then_auto_inject(
    tmp_vault: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Seed 2 lessons, fingerprint a target via Host write, see auto-inject,
    then call recall_past_attacks explicitly with a different stack."""
    lessons_path = tmp_vault.parent / "lessons.jsonl"
    monkeypatch.setattr(
        "hellhound.agent.tool_helpers._lessons_path_for", lambda: lessons_path,
    )

    write_lesson(lessons_path, Lesson(
        id="L-001", engagement="past-medium-1",
        signature=LessonSignature(
            tech_stack=("Jetty", "pac4j-jwt 6.0", "OpenSSH 8.2"),
            ports=(22, 8080), outcome="user.txt + root.txt",
        ),
        chain="JWT alg=none → SSH CA escalation",
        key_steps=("JWT-alg-none", "SSH-CA-private-key"),
        ts="2026-05-10T00:00:00Z",
    ))
    write_lesson(lessons_path, Lesson(
        id="L-002", engagement="past-easy-1",
        signature=LessonSignature(
            tech_stack=("vsftpd 3.0", "OpenSSH 8.2", "Gunicorn"),
            ports=(21, 22, 80), outcome="user.txt + root.txt",
        ),
        chain="PCAP creds → cap_setuid",
        key_steps=("PCAP-creds", "capability-cap_setuid"),
        ts="2026-05-08T00:00:00Z",
    ))

    sandbox = MagicMock()
    sandbox._sessions = {}
    sandbox._listeners = {}
    sandbox._lessons_auto_inject_stacks = set()
    scope = ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32"], excluded=[]))
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")

    # 1. Agent fingerprints a target — Host write with a stack that matches L-001
    host_args = {
        "path": "hosts/1.2.3.4.md",
        "kind": "host",
        "frontmatter": {
            "hostname": "h1", "ip": "1.2.3.4", "alive": True,
            "tech_stack": ["Jetty", "pac4j-jwt 6.0.3", "OpenSSH 8.2p1"],
        },
        "body": "# host\n",
    }
    content, is_error = dispatch_tool(
        "write_note", host_args,
        vault=Vault(tmp_vault), sandbox=sandbox,
        scope_guard=scope, audit=audit,
    )
    assert is_error is False
    assert "PAST-ATTACK MEMORY" in content
    assert "L-001" in content
    assert "L-002" not in content  # different stack

    # 2. Agent calls recall_past_attacks explicitly with a different stack →
    #    the OTHER lesson surfaces
    content2, is_error2 = dispatch_tool(
        "recall_past_attacks",
        {"tech_stack": ["vsftpd 3.0.3", "OpenSSH 8.2p1", "Gunicorn"]},
        vault=Vault(tmp_vault), sandbox=sandbox,
        scope_guard=scope, audit=audit,
    )
    assert is_error2 is False
    payload = json.loads(content2)
    ids = [m["lesson_id"] for m in payload["matches"]]
    assert "L-002" in ids
