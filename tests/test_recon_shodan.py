"""Tests for the Shodan recon client — pure HTTP wrappers, httpx mocked."""
from typing import Any

import httpx
import pytest

from hellhound.recon import shodan


class _FakeResp:
    def __init__(self, status_code: int, payload: Any) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> Any:
        return self._payload


# --- config gate -------------------------------------------------------


def test_is_shodan_configured_true_when_key_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHODAN_API_KEY", "k")
    assert shodan.is_shodan_configured() is True


def test_is_shodan_configured_false_when_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    assert shodan.is_shodan_configured() is False


# --- host lookup -------------------------------------------------------


_HOST_PAYLOAD: dict[str, Any] = {
    "ip_str": "1.2.3.4",
    "hostnames": ["www.acme.com", "acme.com"],
    "org": "Acme Inc",
    "os": "Linux",
    "vulns": ["CVE-2021-1234", "CVE-2020-5678"],
    "data": [
        {
            "port": 443, "transport": "tcp", "product": "nginx",
            "version": "1.18.0", "cpe": ["cpe:/a:nginx:nginx:1.18.0"],
            "data": "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0",
        },
        {
            "port": 22, "transport": "tcp", "product": "OpenSSH",
            "version": "8.2p1", "data": "SSH-2.0-OpenSSH_8.2p1",
        },
    ],
}


def test_host_lookup_parses_services_and_vulns(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    def fake_get(url: str, **kwargs: Any) -> _FakeResp:
        captured["url"] = url
        captured["params"] = kwargs.get("params")
        return _FakeResp(200, _HOST_PAYLOAD)

    monkeypatch.setattr("hellhound.recon.shodan.httpx.get", fake_get)

    host = shodan.shodan_host_lookup("1.2.3.4", api_key="secret")
    assert host is not None
    assert host.ip == "1.2.3.4"
    assert "www.acme.com" in host.hostnames
    assert host.org == "Acme Inc"
    assert "CVE-2021-1234" in host.vulns
    assert {s.port for s in host.services} == {22, 443}
    nginx = next(s for s in host.services if s.port == 443)
    assert nginx.product == "nginx"
    assert nginx.version == "1.18.0"
    # services sorted ascending by port
    assert [s.port for s in host.services] == [22, 443]
    # ip in the path, key passed as a query param (never in the path)
    assert "1.2.3.4" in captured["url"]
    assert captured["params"]["key"] == "secret"


def test_host_lookup_returns_none_on_404(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "hellhound.recon.shodan.httpx.get",
        lambda url, **kw: _FakeResp(404, {"error": "No information available"}),
    )
    assert shodan.shodan_host_lookup("1.2.3.4", api_key="k") is None


def test_host_lookup_returns_none_on_network_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(url: str, **kw: Any) -> _FakeResp:
        raise httpx.ConnectError("down")

    monkeypatch.setattr("hellhound.recon.shodan.httpx.get", boom)
    assert shodan.shodan_host_lookup("1.2.3.4", api_key="k") is None


def test_host_lookup_returns_none_on_bad_json(monkeypatch: pytest.MonkeyPatch) -> None:
    class _BadResp:
        status_code = 200

        def json(self) -> Any:
            raise ValueError("not json")

    monkeypatch.setattr("hellhound.recon.shodan.httpx.get", lambda url, **kw: _BadResp())
    assert shodan.shodan_host_lookup("1.2.3.4", api_key="k") is None


# --- resolve -----------------------------------------------------------


def test_resolve_returns_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "hellhound.recon.shodan.httpx.get", lambda url, **kw: _FakeResp(200, {"acme.com": "1.2.3.4"}),
    )
    assert shodan.shodan_resolve("acme.com", api_key="k") == "1.2.3.4"


def test_resolve_returns_none_when_unresolved(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "hellhound.recon.shodan.httpx.get", lambda url, **kw: _FakeResp(200, {"acme.com": None}),
    )
    assert shodan.shodan_resolve("acme.com", api_key="k") is None
