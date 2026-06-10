"""Tests for the SecurityTrails recon client — httpx mocked."""
from typing import Any

import httpx
import pytest

from hellhound.recon import securitytrails as st


class _FakeResp:
    def __init__(self, status_code: int, payload: Any) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> Any:
        return self._payload


def test_is_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SECURITYTRAILS_API_KEY", raising=False)
    assert st.is_securitytrails_configured() is False
    monkeypatch.setenv("SECURITYTRAILS_API_KEY", "k")
    assert st.is_securitytrails_configured() is True


def test_normalize_domain_strips_scheme_port_path() -> None:
    assert st.normalize_domain("https://Acme.com:443/login") == "acme.com"
    assert st.normalize_domain("acme.com") == "acme.com"


def test_subdomains_joins_labels_to_fqdns(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    def fake_get(url: str, **kwargs: Any) -> _FakeResp:
        captured["url"] = url
        captured["headers"] = kwargs.get("headers")
        return _FakeResp(200, {"subdomains": ["www", "mail", "www"], "subdomain_count": 3})

    monkeypatch.setattr("hellhound.recon.securitytrails.httpx.get", fake_get)
    subs = st.securitytrails_subdomains("acme.com", api_key="secret")
    assert subs == ["mail.acme.com", "www.acme.com"]  # deduped + sorted
    assert "acme.com" in captured["url"]
    assert captured["headers"]["apikey"] == "secret"


def test_subdomains_empty_on_404(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "hellhound.recon.securitytrails.httpx.get", lambda url, **kw: _FakeResp(404, {}),
    )
    assert st.securitytrails_subdomains("acme.com", api_key="k") == []


def test_subdomains_empty_on_network_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(url: str, **kw: Any) -> _FakeResp:
        raise httpx.ConnectError("down")

    monkeypatch.setattr("hellhound.recon.securitytrails.httpx.get", boom)
    assert st.securitytrails_subdomains("acme.com", api_key="k") == []
