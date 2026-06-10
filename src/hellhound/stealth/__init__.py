"""Stealth profiles + tool catalog — drives per-profile command resolution."""
from hellhound.stealth.catalog import resolve_command
from hellhound.stealth.profile import (
    ProfileName,
    StealthProfile,
    UserAgentStrategy,
    get_profile,
)

__all__ = [
    "ProfileName",
    "StealthProfile",
    "UserAgentStrategy",
    "get_profile",
    "resolve_command",
]
