"""StealthProfile: per-profile knobs that drive tool selection and timing.

Four presets ship: `loud`, `normal` (default), `stealth`, `paranoid`. Each
controls scan timing, request rate, jitter, recon source restrictions,
human-confirmation requirement for active exploits, and Tor requirement.
"""
from dataclasses import dataclass
from typing import Literal

# Re-export ProfileName from config so there's a single source of truth and
# scope.yaml's stealth_profile field stays in sync with this module.
from hellhound.config import ProfileName

UserAgentStrategy = Literal["tool_default", "rotating_browser", "impersonate"]


@dataclass(frozen=True)
class StealthProfile:
    """Immutable per-profile configuration.

    Frozen so callers can pass profiles around without worrying about state
    mutation. Construct via `get_profile(name)`; presets are module-level
    constants.
    """

    name: ProfileName
    nmap_timing: str  # T0 | T1 | T2 | T3 | T4 | T5
    nuclei_rate: int  # requests per second
    jitter_pct: float  # 0.0 - 1.0; randomised delay added to each request
    recon_passive_only: bool  # if True, no active probing during recon phase
    requires_human_confirm_for_exploits: bool  # gate active exploits
    requires_tor: bool  # outbound through Tor (V1 — agent must support it)
    user_agent_strategy: UserAgentStrategy


_PROFILES: dict[str, StealthProfile] = {
    "loud": StealthProfile(
        name="loud",
        nmap_timing="T4",
        nuclei_rate=150,
        jitter_pct=0.0,
        recon_passive_only=False,
        requires_human_confirm_for_exploits=False,
        requires_tor=False,
        user_agent_strategy="tool_default",
    ),
    "normal": StealthProfile(
        name="normal",
        nmap_timing="T3",
        nuclei_rate=50,
        jitter_pct=0.20,
        recon_passive_only=False,
        requires_human_confirm_for_exploits=False,
        requires_tor=False,
        user_agent_strategy="rotating_browser",
    ),
    "stealth": StealthProfile(
        name="stealth",
        nmap_timing="T1",
        nuclei_rate=5,
        jitter_pct=0.50,
        recon_passive_only=True,
        requires_human_confirm_for_exploits=True,
        requires_tor=False,
        user_agent_strategy="impersonate",
    ),
    "paranoid": StealthProfile(
        name="paranoid",
        nmap_timing="T0",
        nuclei_rate=1,
        jitter_pct=0.80,
        recon_passive_only=True,
        requires_human_confirm_for_exploits=True,
        requires_tor=True,
        user_agent_strategy="impersonate",
    ),
}


def get_profile(name: str) -> StealthProfile:
    """Return the named preset. Raises KeyError on unknown names."""
    if name not in _PROFILES:
        raise KeyError(f"unknown stealth profile: {name}")
    return _PROFILES[name]


__all__ = ["ProfileName", "StealthProfile", "UserAgentStrategy", "get_profile"]
