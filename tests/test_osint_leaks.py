"""Tests for the OSINT leak-hunter API clients (HIBP + DeHashed).

Pure HTTP wrappers — every test mocks httpx, no real API calls. Verifies
the request shape (auth headers, query params) and the response parsing.
"""
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
import pytest

from hellhound.exploit.osint_leaks import (
    LeakRecord,
    is_dehashed_configured,
    is_hibp_configured,
    query_dehashed,
    query_hibp_domain_breaches,
)

# --- is_*_configured ---------------------------------------------------


def test_is_hibp_configured_true_when_env_key_present(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HIBP_API_KEY", "abc123")
    assert is_hibp_configured() is True


def test_is_hibp_configured_false_when_env_key_absent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    assert is_hibp_configured() is False


def test_is_dehashed_configured_needs_both_email_and_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DEHASHED_API_KEY", "k")
    monkeypatch.delenv("DEHASHED_EMAIL", raising=False)
    assert is_dehashed_configured() is False
    monkeypatch.setenv("DEHASHED_EMAIL", "me@x.com")
    assert is_dehashed_configured() is True


# --- query_hibp_domain_breaches ----------------------------------------


_HIBP_PAYLOAD: dict[str, list[str]] = {
    # email-local-part -> list of breach names the email appeared in
    "alice": ["Adobe", "LinkedIn"],
    "bob":   ["Dropbox"],
}


def test_query_hibp_returns_emails_with_breach_lists() -> None:
    fake = MagicMock()
    fake.status_code = 200
    fake.json.return_value = _HIBP_PAYLOAD
    with patch("httpx.get", return_value=fake) as mock_get:
        out = query_hibp_domain_breaches("acme.com", api_key="abc")
    assert set(out.keys()) == {"alice@acme.com", "bob@acme.com"}
    assert out["alice@acme.com"] == ["Adobe", "LinkedIn"]

    # hibp-api-key header sent, domain in URL path
    call = mock_get.call_args
    assert call.kwargs["headers"]["hibp-api-key"] == "abc"
    assert "acme.com" in call.args[0]


def test_query_hibp_returns_empty_on_non_200() -> None:
    fake = MagicMock()
    fake.status_code = 401
    fake.json.return_value = {}
    with patch("httpx.get", return_value=fake):
        assert query_hibp_domain_breaches("x.test", api_key="k") == {}


def test_query_hibp_returns_empty_on_404_no_breaches_for_domain() -> None:
    """HIBP returns 404 when the domain has no breach history; that's
    a valid 'nothing leaked' answer, not an error."""
    fake = MagicMock()
    fake.status_code = 404
    with patch("httpx.get", return_value=fake):
        assert query_hibp_domain_breaches("clean.test", api_key="k") == {}


def test_query_hibp_returns_empty_on_network_error() -> None:
    with patch("httpx.get", side_effect=httpx.RequestError("dns down")):
        assert query_hibp_domain_breaches("x.test", api_key="k") == {}


# --- query_dehashed ----------------------------------------------------


_DEHASHED_PAYLOAD: dict[str, Any] = {
    "balance": 100,
    "entries": [
        {
            "id": "1",
            "email": "alice@acme.com",
            "username": "alice",
            "password": "Hunter2!",
            "hashed_password": "",
            "database_name": "LinkedIn",
        },
        {
            "id": "2",
            "email": "bob@acme.com",
            "username": "",
            "password": "",
            "hashed_password": "$2y$10$abc...",
            "database_name": "Dropbox",
        },
        {
            "id": "3",
            "email": "carol@acme.com",
            "username": "carol",
            "password": "",
            "hashed_password": "",   # neither pw nor hash → skip
            "database_name": "WeirdLeak",
        },
    ],
}


def test_query_dehashed_parses_entries_into_leak_records() -> None:
    fake = MagicMock()
    fake.status_code = 200
    fake.json.return_value = _DEHASHED_PAYLOAD
    with patch("httpx.get", return_value=fake) as mock_get:
        out = query_dehashed("acme.com", api_key="k", email="me@x.com")

    # alice has password, bob has hash → both kept; carol skipped
    assert len(out) == 2
    by_email = {r.email: r for r in out}
    assert "alice@acme.com" in by_email
    assert by_email["alice@acme.com"].password == "Hunter2!"
    assert by_email["alice@acme.com"].source == "LinkedIn"
    assert "bob@acme.com" in by_email
    assert by_email["bob@acme.com"].password_hash.startswith("$2y$")

    # auth uses basic auth: (email, api_key)
    auth = mock_get.call_args.kwargs["auth"]
    assert auth == ("me@x.com", "k")


def test_query_dehashed_uses_domain_query_when_only_domain_given() -> None:
    fake = MagicMock()
    fake.status_code = 200
    fake.json.return_value = {"entries": []}
    with patch("httpx.get", return_value=fake) as mock_get:
        query_dehashed("acme.com", api_key="k", email="me@x.com")
    params = mock_get.call_args.kwargs["params"]
    # canonical DeHashed query: domain:acme.com
    assert "domain:acme.com" in str(params["query"])


def test_query_dehashed_returns_empty_on_non_200() -> None:
    fake = MagicMock()
    fake.status_code = 403
    fake.json.return_value = {}
    with patch("httpx.get", return_value=fake):
        assert query_dehashed("x", api_key="k", email="m@x") == []


def test_query_dehashed_returns_empty_on_network_error() -> None:
    with patch("httpx.get", side_effect=httpx.RequestError("boom")):
        assert query_dehashed("x", api_key="k", email="m@x") == []


# --- LeakRecord shape --------------------------------------------------


def test_leak_record_holds_email_username_password_hash_and_source() -> None:
    r = LeakRecord(
        email="alice@acme.com",
        username="alice",
        password="Hunter2!",
        password_hash="",
        source="LinkedIn",
    )
    assert r.email == "alice@acme.com"
    assert r.source == "LinkedIn"
    assert r.has_credential is True


def test_leak_record_has_credential_false_when_no_password_no_hash() -> None:
    r = LeakRecord(email="x@x", username="u", password="", password_hash="", source="s")
    assert r.has_credential is False
