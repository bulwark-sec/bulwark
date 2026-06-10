"""Tests for the WAF fingerprinter — pure detection over headers + body."""
import pytest

from hellhound.exploit.waf_detect import detect_waf, is_waf_blocked

# --- detect_waf ---------------------------------------------------------


@pytest.mark.parametrize(
    ("headers", "body", "expected"),
    [
        # Cloudflare
        ({"Server": "cloudflare", "cf-ray": "abc123-CDG"}, "", "cloudflare"),
        ({}, "Attention Required! | Cloudflare", "cloudflare"),
        ({}, "Error 1020 Access denied", "cloudflare"),
        # Akamai
        ({"Server": "AkamaiGHost"}, "", "akamai"),
        ({}, "Reference #18.abc.akamai", "akamai"),
        # Imperva / Incapsula
        ({"X-Iinfo": "8-12345"}, "", "imperva"),
        ({"X-CDN": "Incapsula"}, "", "imperva"),
        ({}, "Powered by Incapsula", "imperva"),
        # AWS WAF
        ({"x-amzn-RequestId": "abc"}, "Request blocked by AWS WAF", "awswaf"),
        # F5 BIG-IP
        ({"Server": "BigIP"}, "", "f5-bigip"),
        ({"Set-Cookie": "BIGipServerpool_x=abc; "}, "", "f5-bigip"),
        # ModSecurity
        ({}, "<title>Not Acceptable!</title> Mod_Security", "modsec"),
        ({"Server": "Apache mod_security/2.9"}, "", "modsec"),
        # Sucuri
        ({"X-Sucuri-ID": "abc"}, "", "sucuri"),
        # Nothing detectable
        ({"Server": "nginx/1.24"}, "<html><body>welcome</body></html>", None),
    ],
)
def test_detect_waf_identifies_known_signatures(
    headers: dict[str, str], body: str, expected: str | None,
) -> None:
    assert detect_waf(headers=headers, body=body) == expected


def test_detect_waf_returns_none_on_empty_inputs() -> None:
    assert detect_waf(headers={}, body="") is None


def test_detect_waf_is_case_insensitive_on_header_names() -> None:
    """HTTP headers are case-insensitive; the detector must normalize."""
    assert detect_waf(headers={"server": "cloudflare"}, body="") == "cloudflare"
    assert detect_waf(headers={"CF-Ray": "abc"}, body="") == "cloudflare"


def test_detect_waf_more_specific_wins_when_signals_overlap() -> None:
    """A response that smells generic AND cloudflare must report cloudflare."""
    headers = {"Server": "cloudflare", "Content-Type": "text/html"}
    body = "Forbidden"  # generic
    assert detect_waf(headers=headers, body=body) == "cloudflare"


# --- is_waf_blocked -----------------------------------------------------


def test_is_waf_blocked_true_for_403_with_waf_signature() -> None:
    assert is_waf_blocked(
        status=403,
        headers={"Server": "cloudflare"},
        body="Attention Required",
    ) is True


def test_is_waf_blocked_true_for_429_with_waf_signature() -> None:
    """Rate-limit responses from WAFs count as blocks."""
    assert is_waf_blocked(
        status=429, headers={"X-Sucuri-ID": "abc"}, body="",
    ) is True


def test_is_waf_blocked_true_for_406_with_modsec() -> None:
    assert is_waf_blocked(
        status=406, headers={"Server": "Apache mod_security/2.9"}, body="",
    ) is True


def test_is_waf_blocked_false_for_200_even_with_cf_header() -> None:
    """Cloudflare in front of a healthy site → not a block."""
    assert is_waf_blocked(
        status=200, headers={"Server": "cloudflare"}, body="<html>ok</html>",
    ) is False


def test_is_waf_blocked_false_for_403_without_any_waf_signature() -> None:
    """Plain 403 from a regular app server isn't a WAF block — just deny."""
    assert is_waf_blocked(
        status=403, headers={"Server": "nginx/1.24"}, body="forbidden",
    ) is False


def test_is_waf_blocked_false_for_404() -> None:
    assert is_waf_blocked(
        status=404, headers={"Server": "cloudflare"}, body="not found",
    ) is False
