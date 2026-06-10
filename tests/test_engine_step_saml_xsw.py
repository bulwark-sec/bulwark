"""Unit tests for saml_xsw_cascade engine-step.

Static analysis of a captured SAML Response — no network, no replay,
no signature verification. Six checks aimed at XSW (XML Signature
Wrapping) pre-conditions + classic SAML misconfigurations:

  1. Response unsigned                  → CWE-347 (sig bypass)
  2. Multiple Assertion elements        → CWE-345 (XSW pre-condition)
  3. Multiple Signature elements        → CWE-345 (XSW pre-condition)
  4. Missing AudienceRestriction        → CWE-345 (cross-SP replay)
  5. Missing NotOnOrAfter               → CWE-613 (no expiry)
  6. SignatureMethod uses SHA1 or MD5   → CWE-327 (weak crypto)

Inputs accepted as either raw XML or base64-encoded (the IdP→SP
transport shape). Multi-finding pattern — one Finding per detected
weakness, matching oauth_audit / jwt_audit / nuclei_run.
"""
import base64
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.saml_xsw_cascade import (
    _check_missing_audience,
    _check_missing_not_on_or_after,
    _check_multiple_assertions,
    _check_multiple_signatures,
    _check_response_unsigned,
    _check_weak_signature_method,
    _normalise_to_xml,
    _parse_saml,
    step_saml_xsw_cascade,
)
from hellhound.vault.schema import Finding

# A baseline well-formed SAML Response — signed at Response level,
# single Assertion, single Signature, audience + expiry present,
# SHA256 signature method. Every check must pass.
_SAFE_SAML = """<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
                ID="_resp" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">
  <saml:Issuer>https://idp.test/</saml:Issuer>
  <ds:Signature>
    <ds:SignedInfo>
      <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
    </ds:SignedInfo>
    <ds:SignatureValue>...</ds:SignatureValue>
  </ds:Signature>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <saml:Assertion ID="_assert" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">
    <saml:Issuer>https://idp.test/</saml:Issuer>
    <saml:Subject><saml:NameID>alice@target</saml:NameID></saml:Subject>
    <saml:Conditions NotBefore="2026-01-01T00:00:00Z" NotOnOrAfter="2026-01-01T01:00:00Z">
      <saml:AudienceRestriction>
        <saml:Audience>https://sp.test/</saml:Audience>
      </saml:AudienceRestriction>
    </saml:Conditions>
  </saml:Assertion>
</samlp:Response>"""


def _make_ctx(payload: str, **overrides: Any) -> StepContext:
    sandbox = MagicMock()
    ctx = StepContext(
        sandbox=sandbox,
        vault=overrides.pop("vault", MagicMock()),
        scope=overrides.pop("scope", MagicMock()),
        audit=overrides.pop("audit", MagicMock()),
        args=overrides.pop("args", {"saml_response": payload}),
    )
    return ctx


# ---------- normalise_to_xml ----------


def test_normalise_to_xml_passes_raw_xml_through() -> None:
    raw = "<root/>"
    assert _normalise_to_xml(raw).strip() == "<root/>"


def test_normalise_to_xml_decodes_base64() -> None:
    raw = "<root>hi</root>"
    b64 = base64.b64encode(raw.encode()).decode()
    assert "<root>hi</root>" in _normalise_to_xml(b64)


def test_normalise_to_xml_raises_on_garbage() -> None:
    import pytest
    with pytest.raises(ValueError):
        _normalise_to_xml("not xml, not base64 either")


def test_normalise_to_xml_accepts_url_encoded_base64() -> None:
    """SAML responses are often URL-encoded in form posts; the wrapper
    should tolerate `+` and `/` in either form."""
    raw = "<root/>"
    b64 = base64.b64encode(raw.encode()).decode()
    # urlsafe base64 substitutes - and _ for + and / — both should work
    urlsafe = b64.replace("+", "-").replace("/", "_")
    assert "<root/>" in _normalise_to_xml(urlsafe)


# ---------- _parse_saml ----------


def test_parse_saml_returns_root_element() -> None:
    root = _parse_saml(_SAFE_SAML)
    assert root.tag.endswith("Response")


def test_parse_saml_raises_on_malformed_xml() -> None:
    import pytest
    with pytest.raises(ValueError):
        _parse_saml("<unclosed>")


def test_parse_saml_raises_on_non_saml_xml() -> None:
    """An XML doc that parses but isn't a SAML Response is rejected —
    the checks below assume a Response root."""
    import pytest
    with pytest.raises(ValueError, match="SAML"):
        _parse_saml("<root>hello</root>")


# ---------- Individual checks ----------


def test_response_unsigned_detected_when_no_signature_child() -> None:
    bad = _SAFE_SAML.replace(
        '<ds:Signature>',
        '<!-- removed: <ds:Signature>',
    ).replace(
        '</ds:Signature>',
        '</ds:Signature> -->',
    )
    root = _parse_saml(bad)
    issue = _check_response_unsigned(root)
    assert issue is not None
    assert issue.cwe == "CWE-347"


def test_response_signed_not_flagged() -> None:
    root = _parse_saml(_SAFE_SAML)
    assert _check_response_unsigned(root) is None


def test_multiple_assertions_flagged() -> None:
    """A SAML Response with two <saml:Assertion> elements is a classic
    XSW pre-condition — the verifier signs one, the consumer reads
    the other."""
    bad = _SAFE_SAML.replace(
        "</samlp:Response>",
        '<saml:Assertion ID="_assert2" Version="2.0" '
        'IssueInstant="2026-01-01T00:00:00Z">'
        '<saml:Issuer>https://idp.test/</saml:Issuer>'
        '<saml:Subject><saml:NameID>admin@target</saml:NameID></saml:Subject>'
        '</saml:Assertion></samlp:Response>',
    )
    root = _parse_saml(bad)
    issue = _check_multiple_assertions(root)
    assert issue is not None
    assert issue.cwe == "CWE-345"


def test_single_assertion_not_flagged() -> None:
    root = _parse_saml(_SAFE_SAML)
    assert _check_multiple_assertions(root) is None


def test_multiple_signatures_flagged() -> None:
    bad = _SAFE_SAML.replace(
        "<saml:Subject>",
        "<ds:Signature><ds:SignedInfo>"
        '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
        "</ds:SignedInfo></ds:Signature><saml:Subject>",
    )
    root = _parse_saml(bad)
    issue = _check_multiple_signatures(root)
    assert issue is not None


def test_single_signature_not_flagged() -> None:
    root = _parse_saml(_SAFE_SAML)
    assert _check_multiple_signatures(root) is None


def test_missing_audience_restriction_flagged() -> None:
    bad = _SAFE_SAML.replace(
        '<saml:AudienceRestriction>',
        '<!-- <saml:AudienceRestriction>',
    ).replace(
        '</saml:AudienceRestriction>',
        '</saml:AudienceRestriction> -->',
    )
    root = _parse_saml(bad)
    issue = _check_missing_audience(root)
    assert issue is not None
    assert issue.cwe == "CWE-345"


def test_audience_present_not_flagged() -> None:
    root = _parse_saml(_SAFE_SAML)
    assert _check_missing_audience(root) is None


def test_missing_not_on_or_after_flagged() -> None:
    bad = _SAFE_SAML.replace(
        'NotOnOrAfter="2026-01-01T01:00:00Z"',
        "",
    )
    root = _parse_saml(bad)
    issue = _check_missing_not_on_or_after(root)
    assert issue is not None
    assert issue.cwe == "CWE-613"


def test_not_on_or_after_present_not_flagged() -> None:
    root = _parse_saml(_SAFE_SAML)
    assert _check_missing_not_on_or_after(root) is None


def test_weak_signature_method_flagged_for_sha1() -> None:
    bad = _SAFE_SAML.replace(
        "rsa-sha256",
        "rsa-sha1",
    ).replace(
        'Algorithm="http://www.w3.org/2001/04/xmldsig-more#',
        'Algorithm="http://www.w3.org/2000/09/xmldsig#',
    )
    root = _parse_saml(bad)
    issue = _check_weak_signature_method(root)
    assert issue is not None
    assert issue.cwe == "CWE-327"


def test_weak_signature_method_flagged_for_md5() -> None:
    bad = _SAFE_SAML.replace(
        "rsa-sha256",
        "rsa-md5",
    )
    root = _parse_saml(bad)
    issue = _check_weak_signature_method(root)
    assert issue is not None


def test_weak_signature_method_not_flagged_for_sha256() -> None:
    root = _parse_saml(_SAFE_SAML)
    assert _check_weak_signature_method(root) is None


# ---------- Cascade behaviour ----------


def test_step_rejects_missing_saml_response() -> None:
    ctx = _make_ctx("", args={})
    result = step_saml_xsw_cascade(ctx)
    assert not result.passed
    assert "saml_response required" in result.message


def test_step_rejects_unparseable_payload() -> None:
    ctx = _make_ctx("this is neither xml nor base64 XML")
    result = step_saml_xsw_cascade(ctx)
    assert not result.passed
    assert "decode" in result.message.lower() or "parse" in result.message.lower()


def test_step_passes_silently_on_safe_response() -> None:
    vault_mock = MagicMock()
    ctx = _make_ctx(_SAFE_SAML, vault=vault_mock)
    result = step_saml_xsw_cascade(ctx)
    assert not result.passed
    vault_mock.write_note.assert_not_called()


def test_step_writes_one_finding_per_issue() -> None:
    """A SAML response with 3 weaknesses → 3 separate Findings."""
    # Strip signature (response_unsigned) AND audience (missing_audience)
    # AND NotOnOrAfter (missing_expiry).
    bad = _SAFE_SAML
    for original, replacement in (
        ('<ds:Signature>', '<!-- <ds:Signature>'),
        ('</ds:Signature>', '</ds:Signature> -->'),
        ('<saml:AudienceRestriction>', '<!-- <saml:AudienceRestriction>'),
        ('</saml:AudienceRestriction>', '</saml:AudienceRestriction> -->'),
        ('NotOnOrAfter="2026-01-01T01:00:00Z"', ''),
    ):
        bad = bad.replace(original, replacement)
    vault_mock = MagicMock()
    vault_mock.next_finding_id.side_effect = [f"F-{i:03d}" for i in range(1, 10)]
    ctx = _make_ctx(bad, vault=vault_mock)
    result = step_saml_xsw_cascade(ctx)
    assert result.passed
    assert vault_mock.write_note.call_count == 3


def test_step_finding_status_is_confirmed() -> None:
    bad = _SAFE_SAML.replace(
        '<saml:AudienceRestriction>', '<!-- <saml:AudienceRestriction>'
    ).replace(
        '</saml:AudienceRestriction>', '</saml:AudienceRestriction> -->'
    )
    vault_mock = MagicMock()
    vault_mock.next_finding_id.return_value = "F-001"
    ctx = _make_ctx(bad, vault=vault_mock)
    step_saml_xsw_cascade(ctx)
    finding: Finding = vault_mock.write_note.call_args.kwargs["model"]
    assert finding.status == "confirmed"


def test_step_accepts_base64_encoded_payload() -> None:
    """Operators usually capture SAML responses base64-encoded from
    the SAMLResponse form parameter — the step must accept that."""
    bad = _SAFE_SAML.replace(
        'NotOnOrAfter="2026-01-01T01:00:00Z"', ''
    )
    b64 = base64.b64encode(bad.encode()).decode()
    vault_mock = MagicMock()
    vault_mock.next_finding_id.return_value = "F-001"
    ctx = _make_ctx(b64, vault=vault_mock)
    result = step_saml_xsw_cascade(ctx)
    assert result.passed
    assert vault_mock.write_note.call_count == 1


# ---------- Schema registration ----------


def test_step_registered_in_global_registry() -> None:
    from hellhound.agent.engine_steps import _REGISTRY
    assert "saml_xsw_cascade" in _REGISTRY
    step_def = _REGISTRY["saml_xsw_cascade"]
    assert "saml_response" in step_def.input_schema["properties"]
    assert step_def.input_schema["required"] == ["saml_response"]
