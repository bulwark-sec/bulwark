"""Tests for the Censys recon client — pure HTTP wrappers, httpx mocked."""
from typing import Any

import httpx
import pytest

from hellhound.recon import censys


class _FakeResp:
    def __init__(self, status_code: int, payload: Any) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> Any:
        return self._payload


def test_is_censys_configured_needs_both(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CENSYS_API_ID", "id")
    monkeypatch.delenv("CENSYS_API_SECRET", raising=False)
    assert censys.is_censys_configured() is False
    monkeypatch.setenv("CENSYS_API_SECRET", "secret")
    assert censys.is_censys_configured() is True


_HOST_PAYLOAD: dict[str, Any] = {
    "result": {
        "ip": "1.2.3.4",
        "autonomous_system": {"name": "Acme AS"},
        "dns": {"names": ["acme.com", "www.acme.com"]},
        "services": [
            {
                "port": 443, "transport_protocol": "TCP", "service_name": "HTTP",
                "software": [{"product": "nginx", "version": "1.18.0"}],
                "banner": "Server: nginx/1.18.0",
            },
            {
                "port": 22, "transport_protocol": "TCP", "service_name": "SSH",
                "software": [{"product": "OpenSSH", "version": "8.2p1"}],
            },
        ],
    },
}


def test_host_lookup_parses_services_and_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    def fake_get(url: str, **kwargs: Any) -> _FakeResp:
        captured["url"] = url
        captured["auth"] = kwargs.get("auth")
        return _FakeResp(200, _HOST_PAYLOAD)

    monkeypatch.setattr("hellhound.recon.censys.httpx.get", fake_get)

    host = censys.censys_host_lookup("1.2.3.4", api_id="id", api_secret="sec")
    assert host is not None
    assert host.ip == "1.2.3.4"
    assert host.asn_org == "Acme AS"
    assert "www.acme.com" in host.names
    assert [s.port for s in host.services] == [22, 443]
    https = next(s for s in host.services if s.port == 443)
    assert https.product == "nginx"
    assert https.version == "1.18.0"
    assert https.transport == "tcp"
    assert captured["auth"] == ("id", "sec")
    assert "1.2.3.4" in captured["url"]


def test_host_lookup_returns_none_on_404(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "hellhound.recon.censys.httpx.get", lambda url, **kw: _FakeResp(404, {}),
    )
    assert censys.censys_host_lookup("1.2.3.4", api_id="i", api_secret="s") is None


def test_host_lookup_returns_none_on_network_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(url: str, **kw: Any) -> _FakeResp:
        raise httpx.ConnectError("down")

    monkeypatch.setattr("hellhound.recon.censys.httpx.get", boom)
    assert censys.censys_host_lookup("1.2.3.4", api_id="i", api_secret="s") is None


def test_host_lookup_returns_none_when_no_result_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "hellhound.recon.censys.httpx.get",
        lambda url, **kw: _FakeResp(200, {"status": "OK"}),
    )
    assert censys.censys_host_lookup("1.2.3.4", api_id="i", api_secret="s") is None
