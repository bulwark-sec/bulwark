"""Tests for the securitytrails_lookup engine-step. Network client mocked."""
from typing import Any
from unittest.mock import MagicMock

import pytest

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.securitytrails_lookup import (
    MAX_HOST_NOTES,
    step_securitytrails_lookup,
)

_MOD = "hellhound.agent.engine_steps.securitytrails_lookup"


def _ctx(args: dict[str, Any] | None = None) -> StepContext:
    return StepContext(
        sandbox=MagicMock(), vault=MagicMock(),
        scope=MagicMock(), audit=MagicMock(),
        args=args if args is not None else {"target": "acme.com"},
    )


def test_requires_target() -> None:
    out = step_securitytrails_lookup(_ctx(args={}))
    assert out.passed is False
    assert "target" in out.message.lower()


def test_skips_when_not_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SECURITYTRAILS_API_KEY", raising=False)
    ctx = _ctx()
    out = step_securitytrails_lookup(ctx)
    assert out.passed is False
    assert "not configured" in out.message.lower()
    ctx.vault.write_note.assert_not_called()  # type: ignore[attr-defined]


def test_writes_inventory_and_one_host_per_subdomain(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITYTRAILS_API_KEY", "k")
    monkeypatch.setattr(
        f"{_MOD}.securitytrails_subdomains",
        MagicMock(return_value=["www.acme.com", "mail.acme.com", "vpn.acme.com"]),
    )
    ctx = _ctx(args={"target": "acme.com"})
    out = step_securitytrails_lookup(ctx)
    assert out.passed is True
    paths = [c.kwargs.get("path", "") for c in ctx.vault.write_note.call_args_list]  # type: ignore[attr-defined]
    assert len([p for p in paths if p.startswith("notes/securitytrails")]) == 1
    assert len([p for p in paths if p.startswith("hosts/")]) == 3
    assert "3" in out.message


def test_host_notes_capped_inventory_keeps_all(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITYTRAILS_API_KEY", "k")
    many = [f"h{i}.acme.com" for i in range(MAX_HOST_NOTES + 10)]
    monkeypatch.setattr(f"{_MOD}.securitytrails_subdomains", MagicMock(return_value=many))
    ctx = _ctx(args={"target": "acme.com"})
    out = step_securitytrails_lookup(ctx)
    assert out.passed is True
    paths = [c.kwargs.get("path", "") for c in ctx.vault.write_note.call_args_list]  # type: ignore[attr-defined]
    host_notes = [p for p in paths if p.startswith("hosts/")]
    assert len(host_notes) == MAX_HOST_NOTES
    # inventory still reports the true total
    inv = next(c for c in ctx.vault.write_note.call_args_list  # type: ignore[attr-defined]
               if c.kwargs.get("path", "").startswith("notes/securitytrails"))
    assert str(MAX_HOST_NOTES + 10) in inv.kwargs["body"]


def test_no_subdomains_passes_false(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITYTRAILS_API_KEY", "k")
    monkeypatch.setattr(f"{_MOD}.securitytrails_subdomains", MagicMock(return_value=[]))
    ctx = _ctx(args={"target": "acme.com"})
    out = step_securitytrails_lookup(ctx)
    assert out.passed is False
    ctx.vault.write_note.assert_not_called()  # type: ignore[attr-defined]


def test_registered_in_registry() -> None:
    from hellhound.agent.engine_steps import _REGISTRY
    assert "securitytrails_lookup" in _REGISTRY
