"""Auto-detect the host's public exit IP.

Single helper that hits ipify and returns the parsed IP, or None if the
network is unreachable. No questionary, no UI — pure function so it can
be called from the TUI's ConfigScreen post-dismiss callback or any other
caller that needs to fill ``ScopeConfig.egress.expected_ip``.
"""
import httpx

_IPIFY_URL = "https://api.ipify.org"
_TIMEOUT_SECONDS = 5.0


def detect_exit_ip(*, timeout: float = _TIMEOUT_SECONDS) -> str | None:
    """Return the host's exit IP from ipify, or None on network failure.

    The returned string is the raw response body (ipify returns the IP
    as plain text). Caller is responsible for validating it before use.
    """
    try:
        response = httpx.get(_IPIFY_URL, timeout=timeout)
    except (httpx.HTTPError, OSError):
        return None
    text = response.text.strip()
    return text or None
