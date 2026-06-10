"""Resolve a stealth-aware command line for a high-level intent.

The agent loop calls ``resolve_command(profile, intent, target)`` instead of
hard-coding shell strings. This keeps stealth-tuning logic in one place and
makes adding a new profile (or swapping a tool) a single-file change.

Currently supported intents:
    - subdomain_enum
    - port_scan
    - http_probe
    - nuclei_scan

Defense-in-depth: every ``target`` value is ``shlex.quote``-d before
interpolation so a target like ``acme.com; rm -rf /`` cannot break out of
the argument position. ScopeGuard.check() is the authoritative pre-execute
gate, but the catalog itself never produces a malformed shell string.
"""
import shlex
from collections.abc import Callable

from hellhound.stealth.profile import StealthProfile

# Each builder takes (profile, quoted_target) and returns a shell command
# string. Builders MUST NOT re-interpolate raw `target` — only the quoted
# value is exposed to them.
Builder = Callable[[StealthProfile, str], str]

# Passive subfinder sources: CT logs, public datasets, archived DNS.
# Order does not matter; subfinder dedupes results.
_PASSIVE_SOURCES = "crtsh,certspotter,hackertarget,alienvault,waybackarchive,dnsdumpster"

# UA used by the `rotating_browser` strategy. Currently a single fixed string;
# V1 should sample from a small pool to make the name match the behavior. Kept
# realistic and recent (Safari 17.4 / macOS 14.4) so it doesn't stand out in
# request logs.
_BROWSER_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/17.4 Safari/605.1.15"
)


def _subdomain_enum(profile: StealthProfile, target: str) -> str:
    if profile.name == "loud":
        return f"subfinder -d {target} -all -recursive -silent"
    if profile.recon_passive_only:
        # Passive sources only: CT logs + public datasets, no DNS brute-force.
        return f"subfinder -d {target} -silent -sources {_PASSIVE_SOURCES}"
    return f"subfinder -d {target} -silent"


def _port_scan(profile: StealthProfile, target: str) -> str:
    # -Pn skips ICMP host discovery — required because the sandbox runs
    # with cap_drop=["ALL"] (no CAP_NET_RAW). Without -Pn nmap tries to
    # ping first and fails with "Operation not permitted" before any TCP
    # probe runs. The host is already verified up by
    # EgressGuard.verify_from_sandbox before the agent starts, so
    # skipping discovery is safe in our deployment.
    #
    # --unprivileged forces TCP connect scan (-sT) and bypasses the Kali
    # /usr/bin/nmap wrapper's auto-`--privileged` mode. The wrapper sees
    # uid != 0 and adds --privileged on the assumption that file caps
    # (cap_net_raw=eip) are present, but the sandbox runs with
    # security_opt=no-new-privileges which strips them at exec time.
    # Without --unprivileged, nmap requests raw sockets and fails with
    # "Couldn't open a raw socket. Operation not permitted". See BUG-003.
    #
    # -sV does banner grabbing per port, which generates extra TCP
    # probes. Even at T0, this is louder than -sn (ping sweep). V1 should
    # gate -sV on `requires_human_confirm_for_exploits` and offer -sn as the
    # passive default for paranoid. For V0 we keep -sV for symmetry across
    # profiles and rely on profile.nmap_timing to throttle.
    return f"nmap -sV -Pn --unprivileged -{profile.nmap_timing} {target}"


def _http_probe(profile: StealthProfile, target: str) -> str:
    if profile.user_agent_strategy == "impersonate":
        # curl-impersonate-chrome ships realistic TLS + JA3 fingerprint
        return f"curl-impersonate-chrome -sSI {target}"
    if profile.user_agent_strategy == "rotating_browser":
        # Currently a single fixed UA — see _BROWSER_UA note above. The
        # strategy name is aspirational for V1 (sample from a pool).
        return f"curl -sSI -A {shlex.quote(_BROWSER_UA)} {target}"
    # tool_default: leave the curl/httpx default UA alone (loud fingerprint)
    return f"httpx -u {target} -silent"


def _nuclei_scan(profile: StealthProfile, target: str) -> str:
    return (
        f"nuclei -u {target} -severity medium,high,critical "
        f"-rate-limit {profile.nuclei_rate} -silent"
    )


_REGISTRY: dict[str, Builder] = {
    "subdomain_enum": _subdomain_enum,
    "port_scan": _port_scan,
    "http_probe": _http_probe,
    "nuclei_scan": _nuclei_scan,
}


def resolve_command(profile: StealthProfile, intent: str, target: str) -> str:
    """Translate a high-level intent + profile into a shell command line.

    Raises KeyError listing the known intents on unknown intent (so the
    agent loop can surface a useful error to the LLM).

    The ``target`` value is always ``shlex.quote``-d before being handed to
    builders, so an attacker-controlled target (e.g. via a jailbroken LLM)
    cannot inject extra shell tokens. ScopeGuard.check() remains the
    authoritative pre-execute gate.
    """
    if intent not in _REGISTRY:
        known = ", ".join(sorted(_REGISTRY))
        raise KeyError(f"unknown intent: {intent!r}; known intents: {known}")
    quoted_target = shlex.quote(target)
    return _REGISTRY[intent](profile, quoted_target)


__all__ = ["resolve_command"]
