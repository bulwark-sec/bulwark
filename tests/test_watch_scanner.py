"""Tests for the watch-mode scanner.

Pure functions over mocked socket / httpx — no real network. Production
behaviour is exercised when an operator runs `hellhound watch`; here we
verify the wiring.
"""
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
import pytest

from hellhound.watch.scanner import (
    DEFAULT_PORTS,
    discover_subdomains_via_crtsh,
    http_banner,
    probe_port,
    scan_target,
)

# --- probe_port --------------------------------------------------------


def test_probe_port_returns_true_when_socket_connects() -> None:
    with patch("socket.create_connection") as mock_conn:
        mock_conn.return_value.__enter__ = MagicMock()
        mock_conn.return_value.__exit__ = MagicMock()
        assert probe_port("acme.com", 443, timeout=1.0) is True
        mock_conn.assert_called_once()
        # timeout actually forwarded
        assert mock_conn.call_args.kwargs.get("timeout") == 1.0


def test_probe_port_returns_false_on_connection_refused() -> None:
    with patch("socket.create_connection", side_effect=ConnectionRefusedError):
        assert probe_port("acme.com", 12345, timeout=0.5) is False


def test_probe_port_returns_false_on_timeout() -> None:
    with patch("socket.create_connection", side_effect=TimeoutError):
        assert probe_port("acme.com", 443, timeout=0.5) is False


def test_probe_port_returns_false_on_os_error() -> None:
    """DNS / network unreachable etc. must not raise."""
    with patch("socket.create_connection", side_effect=OSError("unreachable")):
        assert probe_port("nope.test", 80, timeout=0.5) is False


# --- http_banner --------------------------------------------------------


def test_http_banner_returns_server_header_for_https() -> None:
    fake_resp = MagicMock()
    fake_resp.headers = {"Server": "nginx/1.24.0"}
    with patch("httpx.head", return_value=fake_resp):
        assert http_banner("acme.com", 443, timeout=2.0) == "nginx/1.24.0"


def test_http_banner_returns_server_header_for_plain_http() -> None:
    fake_resp = MagicMock()
    fake_resp.headers = {"Server": "Apache/2.4.58"}
    with patch("httpx.head", return_value=fake_resp) as mock_head:
        assert http_banner("acme.com", 80, timeout=2.0) == "Apache/2.4.58"
        url = mock_head.call_args.args[0]
        assert url.startswith("http://")


def test_http_banner_falls_back_to_xpoweredby_when_no_server() -> None:
    fake_resp = MagicMock()
    fake_resp.headers = {"X-Powered-By": "PHP/8.2.3"}
    with patch("httpx.head", return_value=fake_resp):
        assert http_banner("acme.com", 443, timeout=2.0) == "PHP/8.2.3"


def test_http_banner_returns_none_when_no_useful_headers() -> None:
    fake_resp = MagicMock()
    fake_resp.headers = {"Content-Type": "text/html"}
    with patch("httpx.head", return_value=fake_resp):
        assert http_banner("acme.com", 443, timeout=2.0) is None


def test_http_banner_returns_none_on_http_error() -> None:
    with patch("httpx.head", side_effect=httpx.RequestError("boom")):
        assert http_banner("acme.com", 443, timeout=2.0) is None


# --- discover_subdomains_via_crtsh -------------------------------------


_CRTSH_PAYLOAD: list[dict[str, Any]] = [
    {"name_value": "api.acme.com\nwww.api.acme.com"},
    {"name_value": "blog.acme.com"},
    {"name_value": "*.acme.com"},  # wildcard — must be skipped
    {"name_value": "acme.com"},     # apex — kept
    {"name_value": "STAGING.acme.com"},  # case-folded
]


def _crtsh_response_ok() -> MagicMock:
    fake = MagicMock()
    fake.status_code = 200
    fake.json.return_value = _CRTSH_PAYLOAD
    return fake


def test_discover_subdomains_normalizes_and_dedupes() -> None:
    with patch("httpx.get", return_value=_crtsh_response_ok()):
        out = discover_subdomains_via_crtsh("acme.com", timeout=5.0)
    # all lowercase, no wildcards, no duplicates, sorted
    assert "api.acme.com" in out
    assert "www.api.acme.com" in out
    assert "blog.acme.com" in out
    assert "staging.acme.com" in out
    assert "acme.com" in out
    assert "*.acme.com" not in out
    assert out == sorted(set(out))


def test_discover_subdomains_returns_empty_list_on_error() -> None:
    with patch("httpx.get", side_effect=httpx.RequestError("net down")):
        assert discover_subdomains_via_crtsh("acme.com", timeout=5.0) == []


def test_discover_subdomains_returns_empty_when_crtsh_returns_non_200() -> None:
    bad = MagicMock()
    bad.status_code = 503
    with patch("httpx.get", return_value=bad):
        assert discover_subdomains_via_crtsh("acme.com", timeout=5.0) == []


def test_discover_subdomains_handles_malformed_json() -> None:
    bad = MagicMock()
    bad.status_code = 200
    bad.json.side_effect = ValueError("bad json")
    with patch("httpx.get", return_value=bad):
        assert discover_subdomains_via_crtsh("acme.com", timeout=5.0) == []


# --- scan_target (orchestration) ---------------------------------------


def test_scan_target_returns_baseline_with_target_and_timestamp(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "hellhound.watch.scanner.discover_subdomains_via_crtsh",
        lambda *a, **kw: [],
    )
    monkeypatch.setattr("hellhound.watch.scanner.probe_port",
                        lambda *a, **kw: False)
    monkeypatch.setattr("hellhound.watch.scanner.http_banner",
                        lambda *a, **kw: None)
    b = scan_target("acme.com", ports=(80, 443), timeout=0.1)
    assert b.target == "acme.com"
    assert b.captured_at.tzinfo is not None  # UTC-aware


def test_scan_target_includes_apex_plus_discovered_subdomains(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "hellhound.watch.scanner.discover_subdomains_via_crtsh",
        lambda *a, **kw: ["api.acme.com", "blog.acme.com"],
    )
    monkeypatch.setattr("hellhound.watch.scanner.probe_port",
                        lambda *a, **kw: False)
    monkeypatch.setattr("hellhound.watch.scanner.http_banner",
                        lambda *a, **kw: None)
    b = scan_target("acme.com", ports=(80,), timeout=0.1)
    assert "acme.com" in b.subdomains
    assert "api.acme.com" in b.subdomains
    assert "blog.acme.com" in b.subdomains


def test_scan_target_records_open_ports_per_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "hellhound.watch.scanner.discover_subdomains_via_crtsh",
        lambda *a, **kw: ["api.acme.com"],
    )

    def fake_probe(host: str, port: int, *, timeout: float) -> bool:
        return (host, port) in {("api.acme.com", 443), ("acme.com", 80)}

    monkeypatch.setattr("hellhound.watch.scanner.probe_port", fake_probe)
    monkeypatch.setattr("hellhound.watch.scanner.http_banner",
                        lambda *a, **kw: None)
    b = scan_target("acme.com", ports=(80, 443), timeout=0.1)
    assert b.open_ports == {"api.acme.com": [443], "acme.com": [80]}


def test_scan_target_grabs_banner_only_on_web_ports(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """We don't HEAD random ports — only the web-ish ones."""
    monkeypatch.setattr(
        "hellhound.watch.scanner.discover_subdomains_via_crtsh",
        lambda *a, **kw: [],
    )
    # SSH (22) AND HTTPS (443) both open
    monkeypatch.setattr(
        "hellhound.watch.scanner.probe_port",
        lambda host, port, *, timeout: port in (22, 443),
    )
    banner_calls: list[tuple[str, int]] = []

    def fake_banner(host: str, port: int, *, timeout: float) -> str | None:
        banner_calls.append((host, port))
        return "nginx/1.24"

    monkeypatch.setattr("hellhound.watch.scanner.http_banner", fake_banner)
    b = scan_target("acme.com", ports=(22, 443), timeout=0.1)
    # banner only called for the web port
    assert ("acme.com", 22) not in banner_calls
    assert ("acme.com", 443) in banner_calls
    assert b.banners == {"acme.com:443": "nginx/1.24"}


def test_default_ports_include_canonical_set() -> None:
    """Sanity: the default port list covers ssh, http(s), db, k8s, common."""
    for canonical in (22, 80, 443, 3306, 5432, 8080):
        assert canonical in DEFAULT_PORTS
