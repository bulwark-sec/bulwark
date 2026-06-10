"""Tests for the OAuth-credentials reader used by ClaudeClient.

Pattern: the user runs `claude /login` (Claude Code CLI) which writes a
credentials file at ~/.claude/.credentials.json. ClaudeClient reads the
OAuth access token from that file when no explicit API key is provided,
letting users with Claude Pro/Max subscriptions skip per-token API
billing. This is the same pattern aider / continue.dev / opencode use."""
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from hellhound.llm.claude import (
    ClaudeClient,
    _read_oauth_token_from_credentials_file,
)


def _write_credentials(path: Path, token: str = "sk-ant-oat-XYZ") -> None:
    """Mirror the structure Claude Code writes after `claude /login`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "claudeAiOauth": {
            "accessToken": token,
            "refreshToken": "rt-...",
            "expiresAt": 9999999999,
            "scopes": ["user:inference", "user:profile"],
            "subscriptionType": "max",
        },
    }))


# --- Reader ---------------------------------------------------------------


def test_reader_returns_none_when_file_missing(tmp_path: Path) -> None:
    missing = tmp_path / "nope.json"
    assert _read_oauth_token_from_credentials_file(missing) is None


def test_reader_returns_token_when_file_has_expected_shape(tmp_path: Path) -> None:
    creds = tmp_path / ".credentials.json"
    _write_credentials(creds, token="sk-ant-oat-ABCDEF")
    assert _read_oauth_token_from_credentials_file(creds) == "sk-ant-oat-ABCDEF"


def test_reader_returns_none_when_json_corrupted(tmp_path: Path) -> None:
    creds = tmp_path / ".credentials.json"
    creds.write_text("{not valid json")
    assert _read_oauth_token_from_credentials_file(creds) is None


def test_reader_returns_none_when_oauth_block_absent(tmp_path: Path) -> None:
    creds = tmp_path / ".credentials.json"
    creds.write_text(json.dumps({"something_else": True}))
    assert _read_oauth_token_from_credentials_file(creds) is None


def test_reader_returns_none_when_access_token_empty(tmp_path: Path) -> None:
    """An empty accessToken string should be treated like missing —
    blank string isn't a valid OAuth Bearer credential."""
    creds = tmp_path / ".credentials.json"
    creds.write_text(json.dumps({"claudeAiOauth": {"accessToken": ""}}))
    assert _read_oauth_token_from_credentials_file(creds) is None


def test_reader_returns_none_when_oauth_block_not_dict(tmp_path: Path) -> None:
    creds = tmp_path / ".credentials.json"
    creds.write_text(json.dumps({"claudeAiOauth": "not a dict"}))
    assert _read_oauth_token_from_credentials_file(creds) is None


# --- Client init wiring ---------------------------------------------------


def test_client_uses_api_key_when_provided() -> None:
    """Explicit api_key wins — the OAuth fallback is only consulted when
    the operator doesn't pass a key."""
    with patch("hellhound.llm.claude.anthropic") as anthropic_mock:
        ClaudeClient(api_key="sk-ant-explicit-XYZ")
        anthropic_mock.Anthropic.assert_called_once()
        kwargs = anthropic_mock.Anthropic.call_args.kwargs
        assert kwargs.get("api_key") == "sk-ant-explicit-XYZ"
        # No auth_token leaks through.
        assert "auth_token" not in kwargs


def test_client_falls_back_to_oauth_when_no_api_key(tmp_path: Path) -> None:
    """No api_key + valid OAuth credentials → use OAuth Bearer auth."""
    creds = tmp_path / ".credentials.json"
    _write_credentials(creds, token="sk-ant-oat-FROMFILE")
    with patch(
        "hellhound.llm.claude._claude_credentials_path", return_value=creds,
    ), patch("hellhound.llm.claude.anthropic") as anthropic_mock:
        ClaudeClient(api_key=None)
        kwargs = anthropic_mock.Anthropic.call_args.kwargs
        assert kwargs.get("auth_token") == "sk-ant-oat-FROMFILE"
        # No api_key passed (would override Bearer auth in the SDK).
        assert "api_key" not in kwargs or kwargs.get("api_key") is None


def test_client_raises_when_neither_api_key_nor_oauth_available(
    tmp_path: Path,
) -> None:
    """No API key + no Claude Code login → fail loud with a guidance
    message, not a cryptic auth error from the first API call."""
    with patch(
        "hellhound.llm.claude._claude_credentials_path",
        return_value=tmp_path / "missing.json",
    ), pytest.raises(RuntimeError, match="claude /login"):
        ClaudeClient(api_key=None)


def test_client_api_key_takes_precedence_over_oauth(tmp_path: Path) -> None:
    """Explicit api_key wins even when OAuth creds exist — operator
    intent overrides auto-detection."""
    creds = tmp_path / ".credentials.json"
    _write_credentials(creds, token="sk-ant-oat-IGNORED")
    with patch(
        "hellhound.llm.claude._claude_credentials_path", return_value=creds,
    ), patch("hellhound.llm.claude.anthropic") as anthropic_mock:
        ClaudeClient(api_key="sk-ant-explicit-WINS")
        kwargs = anthropic_mock.Anthropic.call_args.kwargs
        assert kwargs.get("api_key") == "sk-ant-explicit-WINS"


def test_client_treats_empty_string_api_key_as_missing(tmp_path: Path) -> None:
    """A blank api_key from a form input should fall through to OAuth,
    not get passed to the SDK as the literal empty string."""
    creds = tmp_path / ".credentials.json"
    _write_credentials(creds, token="sk-ant-oat-FALLBACK")
    with patch(
        "hellhound.llm.claude._claude_credentials_path", return_value=creds,
    ), patch("hellhound.llm.claude.anthropic") as anthropic_mock:
        ClaudeClient(api_key="")  # blank form field
        kwargs = anthropic_mock.Anthropic.call_args.kwargs
        assert kwargs.get("auth_token") == "sk-ant-oat-FALLBACK"


def test_oauth_mode_has_min_call_interval_set(tmp_path: Path) -> None:
    """OAuth Bearer tokens hit a per-minute rate limit faster than API
    keys — the client self-throttles to stay under the cap."""
    creds = tmp_path / ".credentials.json"
    _write_credentials(creds)
    with patch(
        "hellhound.llm.claude._claude_credentials_path", return_value=creds,
    ), patch("hellhound.llm.claude.anthropic"):
        c = ClaudeClient(api_key=None)
        assert c._min_call_interval_s > 0 


def test_api_key_mode_has_no_throttle() -> None:
    """API keys have higher rate limits; the throttle would slow down
    runs needlessly. Verify it stays off for that path."""
    with patch("hellhound.llm.claude.anthropic"):
        c = ClaudeClient(api_key="sk-explicit")
        assert c._min_call_interval_s == 0 


def test_oauth_mode_bumps_sdk_max_retries(tmp_path: Path) -> None:
    """OAuth Bearer tokens get more aggressive 429s; bump retries so
    the SDK's exponential backoff absorbs them before failing."""
    creds = tmp_path / ".credentials.json"
    _write_credentials(creds)
    with patch(
        "hellhound.llm.claude._claude_credentials_path", return_value=creds,
    ), patch("hellhound.llm.claude.anthropic") as anthropic_mock:
        ClaudeClient(api_key=None)
        kwargs = anthropic_mock.Anthropic.call_args.kwargs
        assert kwargs.get("max_retries", 0) >= 5


def test_throttle_first_call_does_not_sleep(tmp_path: Path) -> None:
    """No previous call timestamp = no need to throttle on call #1."""
    creds = tmp_path / ".credentials.json"
    _write_credentials(creds)
    with patch(
        "hellhound.llm.claude._claude_credentials_path", return_value=creds,
    ), patch("hellhound.llm.claude.anthropic"), patch(
        "hellhound.llm.claude.time.sleep",
    ) as sleep_mock:
        c = ClaudeClient(api_key=None)
        c._throttle_if_needed() 
        sleep_mock.assert_not_called()


def test_throttle_sleeps_when_called_too_quickly(tmp_path: Path) -> None:
    """Two rapid consecutive calls → second one sleeps the gap."""
    creds = tmp_path / ".credentials.json"
    _write_credentials(creds)
    with patch(
        "hellhound.llm.claude._claude_credentials_path", return_value=creds,
    ), patch("hellhound.llm.claude.anthropic"), patch(
        "hellhound.llm.claude.time.sleep",
    ) as sleep_mock, patch(
        "hellhound.llm.claude.time.monotonic",
    ) as clock_mock:
        # Two ticks: t=0 (first call), t=0.5 (second call, only 0.5s elapsed)
        clock_mock.side_effect = [0.0, 0.0, 0.5, 0.5]  # extra reads for safety
        c = ClaudeClient(api_key=None)
        c._throttle_if_needed() 
        c._throttle_if_needed() 
        # Sleep must have been called with the gap (~1.5s for a 2s
        # interval and 0.5s elapsed).
        sleep_mock.assert_called_once()
        delay = sleep_mock.call_args.args[0]
        assert 1.4 < delay < 1.6


def test_throttle_no_sleep_when_interval_already_elapsed(tmp_path: Path) -> None:
    """If 3s has passed since the last call (more than the 2s interval),
    no sleep needed — the rate is already under cap."""
    creds = tmp_path / ".credentials.json"
    _write_credentials(creds)
    with patch(
        "hellhound.llm.claude._claude_credentials_path", return_value=creds,
    ), patch("hellhound.llm.claude.anthropic"), patch(
        "hellhound.llm.claude.time.sleep",
    ) as sleep_mock, patch(
        "hellhound.llm.claude.time.monotonic",
    ) as clock_mock:
        clock_mock.side_effect = [0.0, 0.0, 3.0, 3.0]
        c = ClaudeClient(api_key=None)
        c._throttle_if_needed() 
        c._throttle_if_needed() 
        sleep_mock.assert_not_called()


def test_client_auth_mode_property_reflects_active_path(tmp_path: Path) -> None:
    """Operator-facing flag — lets the engagement bootstrap / logs say
    'using OAuth (subscription)' vs 'using API key (pay-per-token)'."""
    with patch("hellhound.llm.claude.anthropic"):
        c = ClaudeClient(api_key="sk-explicit")
        assert c.auth_mode == "api_key"

    creds = tmp_path / ".credentials.json"
    _write_credentials(creds)
    with patch(
        "hellhound.llm.claude._claude_credentials_path", return_value=creds,
    ), patch("hellhound.llm.claude.anthropic"):
        c = ClaudeClient(api_key=None)
        assert c.auth_mode == "oauth"
