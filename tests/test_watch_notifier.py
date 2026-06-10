"""Tests for the watch-mode notifier (markdown formatting + webhook POST)."""
from unittest.mock import MagicMock, patch

import httpx

from hellhound.watch.baseline import WatchDiff
from hellhound.watch.notifier import (
    format_diff_markdown,
    notify_webhook,
)

# --- format_diff_markdown ----------------------------------------------


def test_format_diff_lists_added_subdomains_first() -> None:
    d = WatchDiff(
        added_subdomains=["staging.acme.com", "dev.acme.com"],
    )
    md = format_diff_markdown("acme.com", d)
    assert "acme.com" in md
    assert "staging.acme.com" in md
    assert "dev.acme.com" in md
    assert "New subdomain" in md or "new subdomain" in md.lower()


def test_format_diff_lists_added_ports_with_host_and_port_numbers() -> None:
    d = WatchDiff(added_ports={"api.acme.com": [8080, 9200]})
    md = format_diff_markdown("acme.com", d)
    assert "api.acme.com" in md
    assert "8080" in md
    assert "9200" in md


def test_format_diff_lists_removed_items_in_separate_section() -> None:
    d = WatchDiff(
        removed_subdomains=["old.acme.com"],
        removed_ports={"api.acme.com": [80]},
    )
    md = format_diff_markdown("acme.com", d)
    assert "old.acme.com" in md
    assert "80" in md
    # Removed items should be distinguishable from added (header / icon)
    assert ("removed" in md.lower() or "closed" in md.lower()
            or "gone" in md.lower())


def test_format_diff_shows_banner_version_bump_old_to_new() -> None:
    d = WatchDiff(
        changed_banners={"api.acme.com:443": ("nginx/1.22.1", "nginx/1.24.0")},
    )
    md = format_diff_markdown("acme.com", d)
    assert "nginx/1.22.1" in md
    assert "nginx/1.24.0" in md
    assert "api.acme.com:443" in md


def test_format_diff_returns_no_op_message_when_diff_empty() -> None:
    md = format_diff_markdown("acme.com", WatchDiff())
    assert "no change" in md.lower() or "nothing" in md.lower()


# --- notify_webhook -----------------------------------------------------


def test_notify_webhook_posts_json_with_target_and_markdown() -> None:
    d = WatchDiff(added_subdomains=["staging.acme.com"])
    fake_resp = MagicMock()
    fake_resp.status_code = 200
    with patch("httpx.post", return_value=fake_resp) as mock_post:
        ok = notify_webhook("https://hooks.slack.com/x/y", "acme.com", d)
    assert ok is True
    mock_post.assert_called_once()
    url = mock_post.call_args.args[0]
    body = mock_post.call_args.kwargs.get("json")
    assert url == "https://hooks.slack.com/x/y"
    assert body is not None
    assert body["target"] == "acme.com"
    # Slack format: a top-level "text" the channel renders directly
    assert "text" in body
    assert "staging.acme.com" in body["text"]


def test_notify_webhook_returns_false_on_non_2xx() -> None:
    fake_resp = MagicMock()
    fake_resp.status_code = 500
    with patch("httpx.post", return_value=fake_resp):
        assert notify_webhook("https://x", "t", WatchDiff(added_subdomains=["a"])) is False


def test_notify_webhook_returns_false_on_network_error() -> None:
    with patch("httpx.post", side_effect=httpx.RequestError("down")):
        assert notify_webhook("https://x", "t", WatchDiff(added_subdomains=["a"])) is False


def test_notify_webhook_skips_post_when_diff_is_empty() -> None:
    """No diff → no webhook spam. Returns True (no work to do)."""
    with patch("httpx.post") as mock_post:
        ok = notify_webhook("https://hooks.slack.com/x", "acme.com", WatchDiff())
    assert ok is True
    mock_post.assert_not_called()
