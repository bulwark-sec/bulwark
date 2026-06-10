"""Tests for StealthProfile presets."""
import pytest

from hellhound.stealth.profile import get_profile


def test_loud_profile_defaults() -> None:
    p = get_profile("loud")
    assert p.nmap_timing == "T4"
    assert p.nuclei_rate == 150
    assert p.recon_passive_only is False


def test_normal_profile_defaults() -> None:
    p = get_profile("normal")
    assert p.nmap_timing == "T3"
    assert p.nuclei_rate == 50
    assert 0 < p.jitter_pct <= 0.30


def test_stealth_profile_passive_recon() -> None:
    p = get_profile("stealth")
    assert p.recon_passive_only is True
    assert p.nmap_timing in ("T1", "T2")
    assert p.nuclei_rate <= 10
    assert p.jitter_pct >= 0.40
    assert p.requires_human_confirm_for_exploits is True


def test_paranoid_profile_strictest() -> None:
    p = get_profile("paranoid")
    assert p.recon_passive_only is True
    assert p.nmap_timing == "T0"
    assert p.nuclei_rate == 1
    assert p.requires_tor is True
    assert p.requires_human_confirm_for_exploits is True


def test_unknown_profile_raises() -> None:
    with pytest.raises(KeyError):
        get_profile("galaxybrain")


def test_profile_is_frozen() -> None:
    """Profiles must be immutable so callers can't mutate shared state."""
    from dataclasses import FrozenInstanceError

    p = get_profile("normal")
    with pytest.raises(FrozenInstanceError):
        p.nuclei_rate = 999  # type: ignore[misc]


def test_profile_name_matches_config_literal() -> None:
    """ProfileName from config and stealth must agree (re-export check)."""
    from hellhound.config import ProfileName as ConfigProfileName
    from hellhound.stealth.profile import ProfileName as StealthProfileName

    # Both should be the same Literal type
    assert ConfigProfileName is StealthProfileName
