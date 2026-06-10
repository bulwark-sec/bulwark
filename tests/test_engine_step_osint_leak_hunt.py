"""Tests for the osint_leak_hunt engine-step.

Verifies the orchestration: HIBP domain query → DeHashed per-record
lookup → vault Credential writes. No real network; httpx is mocked.
"""
from typing import Any
from unittest.mock import MagicMock

import pytest

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.osint_leak_hunt import (
    step_osint_leak_hunt,
)
from hellhound.exploit.osint_leaks import LeakRecord

# --- Helpers -----------------------------------------------------------


def _ctx(args: dict[str, Any] | None = None) -> StepContext:
    return StepContext(
        sandbox=MagicMock(), vault=MagicMock(),
        scope=MagicMock(), audit=MagicMock(),
        args=args if args is not None else {"target_domain": "acme.com"},
    )


# --- Argument validation + config gates --------------------------------


def test_step_fails_without_target_domain() -> None:
    ctx = _ctx(args={})
    out = step_osint_leak_hunt(ctx)
    assert out.passed is False
    assert "target_domain" in out.message


def test_step_skips_when_neither_provider_is_configured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Pure no-op — operator hasn't paid for OSINT APIs."""
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    monkeypatch.delenv("DEHASHED_API_KEY", raising=False)
    monkeypatch.delenv("DEHASHED_EMAIL", raising=False)
    ctx = _ctx()
    out = step_osint_leak_hunt(ctx)
    assert out.passed is False
    assert "not configured" in out.message.lower() or "no provider" in out.message.lower()
    ctx.vault.write_note.assert_not_called()  # type: ignore[attr-defined]


# --- HIBP-only path (configured but no DeHashed) -----------------------


def test_hibp_only_writes_breach_inventory_note(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without DeHashed creds, HIBP alone gives us emails + breaches.
    The step still writes a Note inventorying them so the agent can use
    the list for follow-up tools (cred-spray, login attempts)."""
    monkeypatch.setenv("HIBP_API_KEY", "k")
    monkeypatch.delenv("DEHASHED_API_KEY", raising=False)
    monkeypatch.setattr(
        "hellhound.agent.engine_steps.osint_leak_hunt.query_hibp_domain_breaches",
        lambda domain, **kw: {
            "alice@acme.com": ["Adobe", "LinkedIn"],
            "bob@acme.com":   ["Dropbox"],
        },
    )
    ctx = _ctx()
    out = step_osint_leak_hunt(ctx)
    assert out.passed is True
    notes = [
        c for c in ctx.vault.write_note.call_args_list  # type: ignore[attr-defined]
        if "osint-breaches" in c.kwargs.get("path", "")
    ]
    assert len(notes) == 1
    body = notes[0].kwargs["body"]
    assert "alice@acme.com" in body
    assert "Adobe" in body
    assert "bob@acme.com" in body


# --- DeHashed path: full credentials ----------------------------------


def test_dehashed_path_writes_one_credential_per_leak_record(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    monkeypatch.setenv("DEHASHED_API_KEY", "k")
    monkeypatch.setenv("DEHASHED_EMAIL", "me@x.com")
    records = [
        LeakRecord(
            email="alice@acme.com", username="alice",
            password="Hunter2!", password_hash="", source="LinkedIn",
        ),
        LeakRecord(
            email="bob@acme.com", username="",
            password="", password_hash="$2y$10$abcd...", source="Dropbox",
        ),
    ]
    monkeypatch.setattr(
        "hellhound.agent.engine_steps.osint_leak_hunt.query_dehashed",
        lambda query, **kw: records,
    )
    ctx = _ctx()
    out = step_osint_leak_hunt(ctx)
    assert out.passed is True
    creds = [
        c for c in ctx.vault.write_note.call_args_list  # type: ignore[attr-defined]
        if "creds/" in c.kwargs.get("path", "")
    ]
    assert len(creds) == 2
    # the one with plaintext password
    by_path = {c.kwargs["path"]: c.kwargs["model"] for c in creds}
    alice = next(m for p, m in by_path.items() if "alice" in p.lower())
    assert alice.password == "Hunter2!"
    assert alice.source == "leaked"
    bob = next(m for p, m in by_path.items() if "bob" in p.lower())
    assert bob.hash and bob.hash.startswith("$2y$")
    assert bob.source == "leaked"


def test_dehashed_path_summary_message_mentions_count(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DEHASHED_API_KEY", "k")
    monkeypatch.setenv("DEHASHED_EMAIL", "me@x.com")
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    monkeypatch.setattr(
        "hellhound.agent.engine_steps.osint_leak_hunt.query_dehashed",
        lambda query, **kw: [
            LeakRecord(email=f"u{i}@acme.com", username="", password="p",
                       password_hash="", source="LinkedIn")
            for i in range(5)
        ],
    )
    ctx = _ctx()
    out = step_osint_leak_hunt(ctx)
    assert out.passed is True
    assert "5" in out.message  # surfaces the credential count


def test_dehashed_returns_zero_records_passes_false(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A clean domain (no leaks) → passed=False, no credentials written."""
    monkeypatch.setenv("DEHASHED_API_KEY", "k")
    monkeypatch.setenv("DEHASHED_EMAIL", "me@x.com")
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    monkeypatch.setattr(
        "hellhound.agent.engine_steps.osint_leak_hunt.query_dehashed",
        lambda query, **kw: [],
    )
    ctx = _ctx()
    out = step_osint_leak_hunt(ctx)
    assert out.passed is False
    creds = [
        c for c in ctx.vault.write_note.call_args_list  # type: ignore[attr-defined]
        if "creds/" in c.kwargs.get("path", "")
    ]
    assert creds == []


# --- Both providers configured -----------------------------------------


def test_both_providers_writes_breaches_note_and_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HIBP_API_KEY", "k")
    monkeypatch.setenv("DEHASHED_API_KEY", "k")
    monkeypatch.setenv("DEHASHED_EMAIL", "me@x.com")
    monkeypatch.setattr(
        "hellhound.agent.engine_steps.osint_leak_hunt.query_hibp_domain_breaches",
        lambda domain, **kw: {"alice@acme.com": ["LinkedIn"]},
    )
    monkeypatch.setattr(
        "hellhound.agent.engine_steps.osint_leak_hunt.query_dehashed",
        lambda query, **kw: [
            LeakRecord(email="alice@acme.com", username="alice",
                       password="p", password_hash="", source="LinkedIn"),
        ],
    )
    ctx = _ctx()
    out = step_osint_leak_hunt(ctx)
    assert out.passed is True

    breaches = [
        c for c in ctx.vault.write_note.call_args_list  # type: ignore[attr-defined]
        if "osint-breaches" in c.kwargs.get("path", "")
    ]
    creds = [
        c for c in ctx.vault.write_note.call_args_list  # type: ignore[attr-defined]
        if "creds/" in c.kwargs.get("path", "")
    ]
    assert len(breaches) == 1
    assert len(creds) == 1
