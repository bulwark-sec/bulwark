"""Tests for the VirusTotal recon client — httpx mocked."""
from typing import Any

import httpx
import pytest

from hellhound.recon import virustotal as vt


class _FakeResp:
    def __init__(self, status_code: int, payload: Any) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> Any:
        return self._payload


def test_is_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    assert vt.is_virustotal_configured() is False
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "k")
    assert vt.is_virustotal_configured() is True


def test_subdomains_parses_data_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    def fake_get(url: str, **kwargs: Any) -> _FakeResp:
        captured["url"] = url
        captured["headers"] = kwargs.get("headers")
        return _FakeResp(200, {"data": [
            {"id": "www.acme.com", "type": "domain"},
            {"id": "MAIL.acme.com", "type": "domain"},
        ]})

    monkeypatch.setattr("hellhound.recon.virustotal.httpx.get", fake_get)
    subs = vt.virustotal_subdomains("acme.com", api_key="secret")
    assert subs == ["mail.acme.com", "www.acme.com"]
    assert captured["headers"]["x-apikey"] == "secret"
    assert "acme.com/subdomains" in captured["url"]


def test_resolved_ips_parses_a_records(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {"data": {"attributes": {"last_dns_records": [
        {"type": "A", "value": "1.2.3.4"},
        {"type": "MX", "value": "mail.acme.com"},
        {"type": "AAAA", "value": "2606:4700::1"},
    ]}}}
    monkeypatch.setattr(
        "hellhound.recon.virustotal.httpx.get", lambda url, **kw: _FakeResp(200, payload),
    )
    ips = vt.virustotal_resolved_ips("acme.com", api_key="k")
    assert ips == ["1.2.3.4", "2606:4700::1"]


def test_subdomains_empty_on_non_200(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "hellhound.recon.virustotal.httpx.get", lambda url, **kw: _FakeResp(401, {}),
    )
    assert vt.virustotal_subdomains("acme.com", api_key="k") == []


def test_resolved_ips_empty_on_network_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(url: str, **kw: Any) -> _FakeResp:
        raise httpx.ConnectError("down")

    monkeypatch.setattr("hellhound.recon.virustotal.httpx.get", boom)
    assert vt.virustotal_resolved_ips("acme.com", api_key="k") == []
