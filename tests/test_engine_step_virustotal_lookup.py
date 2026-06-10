"""Tests for the virustotal_lookup engine-step. Network client mocked."""
from typing import Any
from unittest.mock import MagicMock

import pytest

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.virustotal_lookup import step_virustotal_lookup

_MOD = "hellhound.agent.engine_steps.virustotal_lookup"


def _ctx(args: dict[str, Any] | None = None) -> StepContext:
    return StepContext(
        sandbox=MagicMock(), vault=MagicMock(),
        scope=MagicMock(), audit=MagicMock(),
        args=args if args is not None else {"target": "acme.com"},
    )


def test_requires_target() -> None:
    out = step_virustotal_lookup(_ctx(args={}))
    assert out.passed is False
    assert "target" in out.message.lower()


def test_skips_when_not_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    ctx = _ctx()
    out = step_virustotal_lookup(ctx)
    assert out.passed is False
    assert "not configured" in out.message.lower()
    ctx.vault.write_note.assert_not_called()  # type: ignore[attr-defined]


def test_writes_inventory_hosts_and_ip_hint(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "k")
    monkeypatch.setattr(
        f"{_MOD}.virustotal_subdomains",
        MagicMock(return_value=["www.acme.com", "vpn.acme.com"]),
    )
    monkeypatch.setattr(
        f"{_MOD}.virustotal_resolved_ips", MagicMock(return_value=["1.2.3.4"]),
    )
    ctx = _ctx(args={"target": "acme.com"})
    out = step_virustotal_lookup(ctx)
    assert out.passed is True
    paths = [c.kwargs.get("path", "") for c in ctx.vault.write_note.call_args_list]  # type: ignore[attr-defined]
    assert len([p for p in paths if p.startswith("notes/virustotal")]) == 1
    assert len([p for p in paths if p.startswith("hosts/")]) == 2
    assert out.next_hint is not None
    assert "1.2.3.4" in out.next_hint


def test_passes_with_ips_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "k")
    monkeypatch.setattr(f"{_MOD}.virustotal_subdomains", MagicMock(return_value=[]))
    monkeypatch.setattr(
        f"{_MOD}.virustotal_resolved_ips", MagicMock(return_value=["9.9.9.9"]),
    )
    out = step_virustotal_lookup(_ctx(args={"target": "acme.com"}))
    assert out.passed is True
    assert "9.9.9.9" in (out.next_hint or "")


def test_nothing_found_passes_false(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "k")
    monkeypatch.setattr(f"{_MOD}.virustotal_subdomains", MagicMock(return_value=[]))
    monkeypatch.setattr(f"{_MOD}.virustotal_resolved_ips", MagicMock(return_value=[]))
    ctx = _ctx(args={"target": "acme.com"})
    out = step_virustotal_lookup(ctx)
    assert out.passed is False
    ctx.vault.write_note.assert_not_called()  # type: ignore[attr-defined]


def test_registered_in_registry() -> None:
    from hellhound.agent.engine_steps import _REGISTRY
    assert "virustotal_lookup" in _REGISTRY
