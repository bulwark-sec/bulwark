"""Tests for the shodan_lookup engine-step.

Verifies the orchestration: resolve (if hostname) -> host lookup -> vault
Host + Service writes -> CVE next_hint. The network client is mocked.
"""
from typing import Any
from unittest.mock import MagicMock

import pytest

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.shodan_lookup import step_shodan_lookup
from hellhound.recon.shodan import ShodanHost, ShodanService

_MOD = "hellhound.agent.engine_steps.shodan_lookup"


def _ctx(args: dict[str, Any] | None = None) -> StepContext:
    return StepContext(
        sandbox=MagicMock(), vault=MagicMock(),
        scope=MagicMock(), audit=MagicMock(),
        args=args if args is not None else {"target": "1.2.3.4"},
    )


def _host() -> ShodanHost:
    return ShodanHost(
        ip="1.2.3.4",
        hostnames=["www.acme.com"],
        org="Acme",
        os="Linux",
        vulns=["CVE-2021-1234", "CVE-2020-5678"],
        services=[
            ShodanService(port=22, transport="tcp", product="OpenSSH",
                          version="8.2p1", cpe=[], banner="SSH-2.0-OpenSSH_8.2p1"),
            ShodanService(port=443, transport="tcp", product="nginx",
                          version="1.18.0", cpe=[], banner="Server: nginx/1.18.0"),
        ],
    )


def test_requires_target() -> None:
    out = step_shodan_lookup(_ctx(args={}))
    assert out.passed is False
    assert "target" in out.message.lower()


def test_skips_when_not_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    ctx = _ctx()
    out = step_shodan_lookup(ctx)
    assert out.passed is False
    assert "not configured" in out.message.lower()
    ctx.vault.write_note.assert_not_called()  # type: ignore[attr-defined]


def test_writes_host_and_one_service_per_port(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHODAN_API_KEY", "k")
    monkeypatch.setattr(f"{_MOD}.shodan_host_lookup", MagicMock(return_value=_host()))
    ctx = _ctx(args={"target": "1.2.3.4"})
    out = step_shodan_lookup(ctx)
    assert out.passed is True
    paths = [c.kwargs.get("path", "") for c in ctx.vault.write_note.call_args_list]  # type: ignore[attr-defined]
    assert any(p.startswith("hosts/") for p in paths)
    assert len([p for p in paths if p.startswith("services/")]) == 2


def test_next_hint_surfaces_shodan_cves(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHODAN_API_KEY", "k")
    monkeypatch.setattr(f"{_MOD}.shodan_host_lookup", MagicMock(return_value=_host()))
    out = step_shodan_lookup(_ctx(args={"target": "1.2.3.4"}))
    assert out.next_hint is not None
    assert "CVE-2021-1234" in out.next_hint


def test_resolves_hostname_before_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHODAN_API_KEY", "k")
    resolve = MagicMock(return_value="9.9.9.9")
    lookup = MagicMock(return_value=_host())
    monkeypatch.setattr(f"{_MOD}.shodan_resolve", resolve)
    monkeypatch.setattr(f"{_MOD}.shodan_host_lookup", lookup)
    out = step_shodan_lookup(_ctx(args={"target": "acme.com"}))
    assert out.passed is True
    assert resolve.call_args.args[0] == "acme.com"
    assert lookup.call_args.args[0] == "9.9.9.9"


def test_ip_target_skips_resolve(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHODAN_API_KEY", "k")
    resolve = MagicMock(return_value="0.0.0.0")
    monkeypatch.setattr(f"{_MOD}.shodan_resolve", resolve)
    monkeypatch.setattr(f"{_MOD}.shodan_host_lookup", MagicMock(return_value=_host()))
    out = step_shodan_lookup(_ctx(args={"target": "1.2.3.4"}))
    assert out.passed is True
    resolve.assert_not_called()


def test_unresolvable_hostname_passes_false(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHODAN_API_KEY", "k")
    monkeypatch.setattr(f"{_MOD}.shodan_resolve", MagicMock(return_value=None))
    ctx = _ctx(args={"target": "nope.invalid"})
    out = step_shodan_lookup(ctx)
    assert out.passed is False
    assert "resolve" in out.message.lower()
    ctx.vault.write_note.assert_not_called()  # type: ignore[attr-defined]


def test_no_shodan_record_passes_false(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHODAN_API_KEY", "k")
    monkeypatch.setattr(f"{_MOD}.shodan_host_lookup", MagicMock(return_value=None))
    ctx = _ctx(args={"target": "1.2.3.4"})
    out = step_shodan_lookup(ctx)
    assert out.passed is False
    ctx.vault.write_note.assert_not_called()  # type: ignore[attr-defined]


def test_registered_in_registry() -> None:
    from hellhound.agent.engine_steps import _REGISTRY
    assert "shodan_lookup" in _REGISTRY
