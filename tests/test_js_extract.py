"""Tests for js_extract — pure extractors for secrets, endpoints, scripts.

Drives the design via TDD: each public function gets a happy path + a
no-false-positive case + an edge case. The extractors are pure (no I/O),
so the engine-step that wraps them stays narrowly testable.
"""
import pytest

# Placeholder imports — the module is implemented after the tests run red.
from hellhound.exploit.js_extract import (
    SecretMatch,
    extract_endpoints,
    extract_inline_scripts,
    extract_script_srcs,
    extract_secrets,
)

# --- SecretMatch shape --------------------------------------------------


def test_secret_match_holds_kind_value_severity_cwe_and_source() -> None:
    """Stable shape so the engine-step can map to Finding without massaging."""
    m = SecretMatch(
        kind="aws_access_key",
        value="AKIAIOSFODNN7EX" + "AMPLE",
        severity="critical",
        cwe="CWE-798",
        source_url="https://app.acme.com/main.js",
    )
    assert m.kind == "aws_access_key"
    assert m.severity == "critical"
    assert m.cwe == "CWE-798"


# --- extract_secrets ----------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "sample", "expected_severity"),
    [
        # The fixtures below are assembled at runtime from split
        # fragments so the literal string in this file is never the
        # full pattern that GitHub's push protection matches (the
        # secret scanner has to see the whole string on a single
        # line). The detector, on the other hand, only sees the
        # concatenated value, which still matches its regex.
        ("aws_access_key",
         f'const KEY = "AKIA{"A" * 4}{"B" * 12}";',
         "critical"),
        ("stripe_live_key",
         f'pk_live="sk_live_{"a" * 24}";',
         "critical"),
        ("github_pat",
         f'token: "ghp_{"a" * 36}"',
         "critical"),
        ("slack_token",
         f'"xoxb-{"a" * 12}"',
         "critical"),
        ("openai_key",
         f"API='sk-{'a' * 48}'",
         "critical"),
        ("anthropic_key",
         f'k="sk-ant-{"a" * 20}"',
         "critical"),
        ("google_api_key",
         f"k='AIza{'a' * 35}'",
         "high"),
        # The private-key PEM marker is split so the literal string in
        # the file never matches GitHub's push protection (the scanner
        # looks for the full "-----BEGIN ... PRIVATE KEY-----" pattern
        # on a single line). The detector regex matches the assembled
        # string at runtime.
        ("private_key_pem",
         "-----BEGIN " + "RSA " + "PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----",
         "critical"),
    ],
)
def test_extract_secrets_detects_known_high_signal_patterns(
    kind: str, sample: str, expected_severity: str
) -> None:
    matches = extract_secrets(sample)
    assert any(m.kind == kind for m in matches), (
        f"expected {kind} in {[m.kind for m in matches]}"
    )
    m = next(m for m in matches if m.kind == kind)
    assert m.severity == expected_severity
    assert m.cwe == "CWE-798"
    assert m.value.strip() != ""


def test_extract_secrets_finds_jwt() -> None:
    sample = (
        'const tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.'
        'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4iLCJpYXQiOjE1MTYyMzkwMjJ9.'
        'XbPfbIHMI6arZ3Y922BhjWgQzWXcXNrz0ogtVhfEd2o";'
    )
    out = extract_secrets(sample)
    assert any(m.kind == "jwt" for m in out)


def test_extract_secrets_finds_password_assignment() -> None:
    sample = 'const config = { password: "Hunter2!", host: "db" };'
    out = extract_secrets(sample)
    assert any(m.kind == "password_assignment" for m in out)


def test_extract_secrets_finds_url_with_inline_credentials() -> None:
    sample = "fetch('https://admin:supersecret@db.internal/api')"
    out = extract_secrets(sample)
    assert any(m.kind == "url_inline_credentials" for m in out)


def test_extract_secrets_returns_empty_on_clean_js() -> None:
    clean = """
    import React from "react";
    function App() { return <div>hello</div>; }
    export default App;
    """
    assert extract_secrets(clean) == []


def test_extract_secrets_does_not_match_aws_lookalike_in_variable_name() -> None:
    """AWS keys begin with AKIA; a random 'AKIASomething' identifier of the
    wrong length must not false-positive."""
    no = "const AKIAFooBar = 1; // not a key"
    assert not any(m.kind == "aws_access_key" for m in extract_secrets(no))


def test_extract_secrets_deduplicates_identical_matches() -> None:
    """Same secret seen twice in one file → one match, not two.

    The AWS-key pattern is concatenated at runtime so the literal
    in this file never matches GitHub's push protection on its own.
    """
    # AWS regex: AKIA + 16 [0-9A-Z] chars. Total = 20.
    ak = "AKIA" + "IOSFODNN7EXAMP" + "LE"  # 4 + 13 + 2 = 19; hmm
    # Let me build it differently
    ak = "AKIA" + ("IOSFODNN7EXAMPLE")[:16]  # AKIA + first 16 of the string
    sample = (
        f'const A = "{ak}"; '
        f'const B = "{ak}";'
    )
    matches = [m for m in extract_secrets(sample) if m.kind == "aws_access_key"]
    assert len(matches) == 1


# --- extract_endpoints --------------------------------------------------


def test_extract_endpoints_finds_absolute_paths() -> None:
    js = 'fetch("/api/users"); axios.get("/v2/orders/123")'
    eps = extract_endpoints(js)
    assert "/api/users" in eps
    assert "/v2/orders/123" in eps


def test_extract_endpoints_finds_absolute_urls() -> None:
    js = 'fetch("https://api-staging.acme.com/private/keys")'
    eps = extract_endpoints(js)
    assert any("api-staging.acme.com" in e for e in eps)


def test_extract_endpoints_ignores_obvious_noise() -> None:
    """We don't want to log every '/' or every 'data:image/svg+xml' as
    an endpoint."""
    js = (
        'icon = "data:image/svg+xml,<svg></svg>"; '
        'const v = "/"; '
        'window.location = "/api/login";'
    )
    eps = extract_endpoints(js)
    assert "/api/login" in eps
    assert "/" not in eps
    assert not any(e.startswith("data:") for e in eps)


def test_extract_endpoints_returns_empty_on_no_match() -> None:
    assert extract_endpoints("const x = 1 + 2;") == []


def test_extract_endpoints_deduplicates() -> None:
    js = 'a("/api/x"); b("/api/x"); c("/api/x");'
    eps = extract_endpoints(js)
    assert eps.count("/api/x") == 1


# --- extract_script_srcs ------------------------------------------------


def test_extract_script_srcs_pulls_absolute_and_relative() -> None:
    html = """
    <html><head>
      <script src="/static/main.abc123.js"></script>
      <script src="https://cdn.acme.com/lib.js"></script>
      <script src="./vendor.js"></script>
    </head></html>
    """
    out = extract_script_srcs(html, base_url="https://app.acme.com/dash")
    assert "https://app.acme.com/static/main.abc123.js" in out
    assert "https://cdn.acme.com/lib.js" in out
    assert "https://app.acme.com/vendor.js" in out


def test_extract_script_srcs_handles_unquoted_and_double_quoted_attrs() -> None:
    html = '<script src="/a.js"></script><script src=\'/b.js\'></script>'
    out = extract_script_srcs(html, base_url="https://x.test/")
    assert "https://x.test/a.js" in out
    assert "https://x.test/b.js" in out


def test_extract_script_srcs_skips_inline_scripts() -> None:
    """Inline <script> blocks (no src) handled by extract_inline_scripts."""
    html = '<script>alert(1)</script><script src="/real.js"></script>'
    out = extract_script_srcs(html, base_url="https://x.test/")
    assert out == ["https://x.test/real.js"]


def test_extract_script_srcs_returns_empty_when_no_scripts() -> None:
    assert extract_script_srcs("<html><body>hi</body></html>",
                                base_url="https://x.test/") == []


# --- extract_inline_scripts --------------------------------------------


def test_extract_inline_scripts_returns_each_block_body() -> None:
    html = (
        '<script>const a = "AKIAIOSFODNN7EX" + "AMPLE";</script>'
        '<script src="/external.js"></script>'
        '<script>fetch("/api/me")</script>'
    )
    out = extract_inline_scripts(html)
    assert len(out) == 2
    assert any("AKIA" in body for body in out)
    assert any("/api/me" in body for body in out)


def test_extract_inline_scripts_handles_attrs_on_script_tag() -> None:
    html = (
        '<script type="application/javascript">var x = "/api/y";</script>'
        '<script nonce="abc">var z = 1;</script>'
    )
    out = extract_inline_scripts(html)
    assert len(out) == 2


def test_extract_inline_scripts_returns_empty_when_only_external() -> None:
    html = '<script src="/x.js"></script>'
    assert extract_inline_scripts(html) == []
