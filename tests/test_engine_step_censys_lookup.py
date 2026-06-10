"""Tests for the censys_lookup engine-step. The network client is mocked."""
from typing import Any
from unittest.mock import MagicMock

import pytest

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.censys_lookup import step_censys_lookup
from hellhound.recon.censys import CensysHost, CensysService

_MOD = "hellhound.agent.engine_steps.censys_lookup"


def _ctx(args: dict[str, Any] | None = None) -> StepContext:
    return StepContext(
        sandbox=MagicMock(), vault=MagicMock(),
        scope=MagicMock(), audit=MagicMock(),
        args=args if args is not None else {"target": "1.2.3.4"},
    )


def _host() -> CensysHost:
    return CensysHost(
        ip="1.2.3.4",
        names=["acme.com"],
        asn_org="Acme AS",
        services=[
            CensysService(port=22, transport="tcp", service_name="SSH",
                          product="OpenSSH", version="8.2p1", banner="SSH-2.0"),
            CensysService(port=443, transport="tcp", service_name="HTTP",
                          product="nginx", version="1.18.0", banner="Server: nginx"),
        ],
    )


def test_requires_target() -> None:
    out = step_censys_lookup(_ctx(args={}))
    assert out.passed is False
    assert "target" in out.message.lower()


def test_skips_when_not_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CENSYS_API_ID", raising=False)
    monkeypatch.delenv("CENSYS_API_SECRET", raising=False)
    ctx = _ctx()
    out = step_censys_lookup(ctx)
    assert out.passed is False
    assert "not configured" in out.message.lower()
    ctx.vault.write_note.assert_not_called()  # type: ignore[attr-defined]


def test_hostname_target_rejected_with_hint(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CENSYS_API_ID", "i")
    monkeypatch.setenv("CENSYS_API_SECRET", "s")
    ctx = _ctx(args={"target": "acme.com"})
    out = step_censys_lookup(ctx)
    assert out.passed is False
    assert "ip" in out.message.lower()
    ctx.vault.write_note.assert_not_called()  # type: ignore[attr-defined]


def test_writes_host_and_one_service_per_port(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CENSYS_API_ID", "i")
    monkeypatch.setenv("CENSYS_API_SECRET", "s")
    monkeypatch.setattr(f"{_MOD}.censys_host_lookup", MagicMock(return_value=_host()))
    ctx = _ctx(args={"target": "1.2.3.4"})
    out = step_censys_lookup(ctx)
    assert out.passed is True
    paths = [c.kwargs.get("path", "") for c in ctx.vault.write_note.call_args_list]  # type: ignore[attr-defined]
    assert any(p.startswith("hosts/") for p in paths)
    assert len([p for p in paths if p.startswith("services/")]) == 2


def test_next_hint_lists_software_for_cve_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CENSYS_API_ID", "i")
    monkeypatch.setenv("CENSYS_API_SECRET", "s")
    monkeypatch.setattr(f"{_MOD}.censys_host_lookup", MagicMock(return_value=_host()))
    out = step_censys_lookup(_ctx(args={"target": "1.2.3.4"}))
    assert out.next_hint is not None
    assert "nginx" in out.next_hint


def test_no_record_passes_false(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CENSYS_API_ID", "i")
    monkeypatch.setenv("CENSYS_API_SECRET", "s")
    monkeypatch.setattr(f"{_MOD}.censys_host_lookup", MagicMock(return_value=None))
    ctx = _ctx(args={"target": "1.2.3.4"})
    out = step_censys_lookup(ctx)
    assert out.passed is False
    ctx.vault.write_note.assert_not_called()  # type: ignore[attr-defined]


def test_registered_in_registry() -> None:
    from hellhound.agent.engine_steps import _REGISTRY
    assert "censys_lookup" in _REGISTRY
