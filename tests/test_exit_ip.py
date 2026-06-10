"""Tests for hellhound.exit_ip — pure detect_exit_ip helper."""
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest

from hellhound.exit_ip import detect_exit_ip


def test_detect_exit_ip_returns_response_text(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_response = MagicMock()
    fake_response.text = "88.125.162.25"
    monkeypatch.setattr(
        "hellhound.exit_ip.httpx.get", lambda *a, **kw: fake_response
    )
    assert detect_exit_ip() == "88.125.162.25"


def test_detect_exit_ip_strips_whitespace(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_response = MagicMock()
    fake_response.text = "  88.125.162.25\n"
    monkeypatch.setattr(
        "hellhound.exit_ip.httpx.get", lambda *a, **kw: fake_response
    )
    assert detect_exit_ip() == "88.125.162.25"


def test_detect_exit_ip_returns_none_on_http_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def raise_http_error(*a: Any, **kw: Any) -> Any:
        raise httpx.HTTPError("boom")

    monkeypatch.setattr("hellhound.exit_ip.httpx.get", raise_http_error)
    assert detect_exit_ip() is None


def test_detect_exit_ip_returns_none_on_os_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def raise_os_error(*a: Any, **kw: Any) -> Any:
        raise OSError("no network")

    monkeypatch.setattr("hellhound.exit_ip.httpx.get", raise_os_error)
    assert detect_exit_ip() is None


def test_detect_exit_ip_returns_none_on_empty_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_response = MagicMock()
    fake_response.text = "   "
    monkeypatch.setattr(
        "hellhound.exit_ip.httpx.get", lambda *a, **kw: fake_response
    )
    assert detect_exit_ip() is None
