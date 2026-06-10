"""Tests for hellhound.config_builder — pure functions only."""
from datetime import date
from typing import Any

import pytest
from pydantic import ValidationError

from hellhound.config import ScopeConfig
from hellhound.config_builder import _slugify, build_scope_config


def test_slugify_lowercases_and_replaces_spaces() -> None:
    assert _slugify("Juice Shop") == "juice-shop"


def test_slugify_strips_special_chars() -> None:
    assert _slugify("Juice Shop / Test!") == "juice-shop-test"


def test_slugify_collapses_consecutive_separators() -> None:
    assert _slugify("foo   bar___baz") == "foo-bar-baz"


def test_slugify_strips_leading_trailing_separators() -> None:
    assert _slugify("--foo--") == "foo"


def test_slugify_preserves_digits() -> None:
    assert _slugify("Client-2026") == "client-2026"


def _base_answers() -> dict[str, Any]:
    return {
        "target": "juice-shop.local",
        "provider": "kimi-code",
        "budget": 5.0,
        "stealth_profile": "normal",
        "auth_pdf": "./auth.pdf",
        "auth_pdf_sha256": "sha256:" + "a" * 64,
        "expected_ip": "88.125.162.25",
    }


def test_build_scope_config_routes_domain_to_domains() -> None:
    cfg = build_scope_config(_base_answers())
    assert cfg.scope.domains == ["juice-shop.local"]
    assert cfg.scope.ips == []


def test_build_scope_config_routes_ipv4_to_ips_with_slash32() -> None:
    answers = _base_answers()
    answers["target"] = "192.168.1.10"
    cfg = build_scope_config(answers)
    assert cfg.scope.ips == ["192.168.1.10/32"]
    assert cfg.scope.domains == []


def test_build_scope_config_routes_ipv6_to_ips_with_slash128() -> None:
    answers = _base_answers()
    answers["target"] = "2001:db8::1"
    cfg = build_scope_config(answers)
    assert cfg.scope.ips == ["2001:db8::1/128"]
    assert cfg.scope.domains == []


def test_build_scope_config_uses_engagement_client_when_provided() -> None:
    answers = _base_answers()
    answers["engagement_client"] = "custom-name"
    cfg = build_scope_config(answers)
    assert cfg.engagement.client == "custom-name"


def test_build_scope_config_derives_client_from_target_when_absent() -> None:
    cfg = build_scope_config(_base_answers())
    assert cfg.engagement.client == "juice-shop-local"


def test_build_scope_config_uses_today_for_engagement_date() -> None:
    cfg = build_scope_config(_base_answers())
    assert cfg.engagement.date == date.today()


def test_build_scope_config_passes_through_excluded_default_empty() -> None:
    cfg = build_scope_config(_base_answers())
    assert cfg.scope.excluded == []


def test_build_scope_config_passes_through_excluded_when_provided() -> None:
    answers = _base_answers()
    answers["excluded"] = ["192.168.1.0/24", "10.0.0.0/8"]
    cfg = build_scope_config(answers)
    assert cfg.scope.excluded == ["192.168.1.0/24", "10.0.0.0/8"]


def test_build_scope_config_returns_validated_scope_config() -> None:
    cfg = build_scope_config(_base_answers())
    assert isinstance(cfg, ScopeConfig)
    assert cfg.budget_usd == 5.0
    assert cfg.stealth_profile == "normal"
    assert cfg.egress.expected_ip == "88.125.162.25"
    assert cfg.egress.provider == "host-direct"
    assert cfg.authorization.hash == "sha256:" + "a" * 64
    assert cfg.authorization.signed_pdf == "./auth.pdf"


def test_build_scope_config_invalid_hash_raises() -> None:
    answers = _base_answers()
    answers["auth_pdf_sha256"] = "not-a-valid-sha"
    with pytest.raises(ValidationError):
        build_scope_config(answers)


def test_build_scope_config_vpn_absent_is_none() -> None:
    cfg = build_scope_config(_base_answers())
    assert cfg.vpn_config is None


def test_build_scope_config_carries_vpn_ovpn_path() -> None:
    answers = _base_answers()
    answers["vpn_ovpn"] = "/data/operators/lab.ovpn"
    cfg = build_scope_config(answers)
    assert cfg.vpn_config == "/data/operators/lab.ovpn"


def test_build_scope_config_blank_vpn_ovpn_normalises_to_none() -> None:
    """A blank Setup field sends '' — must not become a bogus VPN path."""
    answers = _base_answers()
    answers["vpn_ovpn"] = ""
    cfg = build_scope_config(answers)
    assert cfg.vpn_config is None


def test_build_scope_config_accepts_injected_today() -> None:
    fixed = date(2026, 1, 15)
    cfg = build_scope_config(_base_answers(), today=fixed)
    assert cfg.engagement.date == fixed


def test_build_scope_config_rejects_empty_engagement_client() -> None:
    answers = _base_answers()
    answers["target"] = "!!!"
    answers["engagement_client"] = ""
    with pytest.raises(ValidationError):
        build_scope_config(answers)


# ----- HTB auto-detection by IP range


def test_htb_mode_auto_enabled_for_10_129_range() -> None:
    """10.129.0.0/16 is HTB's current lab range — auto-enable HTB mode
    so the bootstrap tells the agent to hunt 2 hex flags."""
    from hellhound.config_builder import build_scope_config
    cfg = build_scope_config({
        "target": "10.129.244.208",
        "auth_pdf_sha256": "sha256:" + "a"*64,
        "auth_pdf": "/tmp/x.pdf",
        "expected_ip": "1.2.3.4",
        "budget": 5.0,
        "stealth_profile": "normal",
    })
    assert cfg.scope.htb_mode is True
    assert cfg.scope.flags_expected == 2


def test_htb_mode_auto_enabled_for_10_10_10_range() -> None:
    """HTB starting point boxes use 10.10.10.0/24."""
    from hellhound.config_builder import build_scope_config
    cfg = build_scope_config({
        "target": "10.10.10.42",
        "auth_pdf_sha256": "sha256:" + "a"*64,
        "auth_pdf": "/tmp/x.pdf",
        "expected_ip": "1.2.3.4",
        "budget": 5.0,
        "stealth_profile": "normal",
    })
    assert cfg.scope.htb_mode is True
    assert cfg.scope.flags_expected == 2


def test_htb_mode_not_enabled_for_other_ip_ranges() -> None:
    """Real engagement targets stay non-HTB so the agent doesn't get
    HTB-specific guidance (search /home/*/user.txt etc.) when working
    against a production system."""
    from hellhound.config_builder import build_scope_config
    cfg = build_scope_config({
        "target": "203.0.113.42",  # public test range
        "auth_pdf_sha256": "sha256:" + "a"*64,
        "auth_pdf": "/tmp/x.pdf",
        "expected_ip": "1.2.3.4",
        "budget": 5.0,
        "stealth_profile": "normal",
    })
    assert cfg.scope.htb_mode is False
    assert cfg.scope.flags_expected == 0


def test_htb_mode_not_enabled_for_domain_target() -> None:
    """A domain target (not an IP) skips HTB auto-detect — HTB boxes
    are addressed by IP, never by domain."""
    from hellhound.config_builder import build_scope_config
    cfg = build_scope_config({
        "target": "juice-shop.htb",
        "auth_pdf_sha256": "sha256:" + "a"*64,
        "auth_pdf": "/tmp/x.pdf",
        "expected_ip": "1.2.3.4",
        "budget": 5.0,
        "stealth_profile": "normal",
    })
    assert cfg.scope.htb_mode is False


def test_bootstrap_message_mentions_htb_flag_objective_when_htb_mode() -> None:
    """Critical: the bootstrap MUST tell the agent its goal is to
    capture 2 hex flags. Without this push, the agent stays in recon
    mode and never exploits (observed in the 2026-05-27 run)."""
    from datetime import date

    from hellhound.config import (
        Authorization,
        Egress,
        Engagement,
        Scope,
        ScopeConfig,
    )
    from hellhound.engagement import build_bootstrap_message
    cfg = ScopeConfig(
        engagement=Engagement(client="htb-box", date=date(2026, 1, 1)),
        authorization=Authorization(hash="sha256:" + "a"*64, signed_pdf="/x.pdf"),
        scope=Scope(ips=["10.129.244.208/32"], htb_mode=True, flags_expected=2),
        egress=Egress(provider="host-direct", expected_ip="1.2.3.4"),
        budget_usd=5.0,
        stealth_profile="normal",
    )
    msg = build_bootstrap_message(cfg, budget_usd=5.0, max_steps=80, operator_task="pwn it")
    low = msg.lower()
    # Goal stated explicitly
    assert "user.txt" in low and "root.txt" in low
    assert "hex" in low or "32" in msg
    assert "2 hex flag" in low or "2 flag" in low or "two flag" in low
    # Chain hint
    assert "user" in low and "root" in low


def test_bootstrap_message_no_htb_section_when_htb_mode_off() -> None:
    from datetime import date

    from hellhound.config import (
        Authorization,
        Egress,
        Engagement,
        Scope,
        ScopeConfig,
    )
    from hellhound.engagement import build_bootstrap_message
    cfg = ScopeConfig(
        engagement=Engagement(client="prod", date=date(2026, 1, 1)),
        authorization=Authorization(hash="sha256:" + "a"*64, signed_pdf="/x.pdf"),
        scope=Scope(domains=["target.com"]),  # htb_mode default False
        egress=Egress(provider="host-direct", expected_ip="1.2.3.4"),
        budget_usd=5.0,
        stealth_profile="normal",
    )
    msg = build_bootstrap_message(cfg, budget_usd=5.0, max_steps=30, operator_task="audit")
    assert "user.txt" not in msg.lower()
    assert "root.txt" not in msg.lower()
