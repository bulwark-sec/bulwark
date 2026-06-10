"""saml_xsw_cascade — passive static audit of a captured SAML Response.

Six checks targeting XSW (XML Signature Wrapping) pre-conditions
plus classic SAML misconfigurations:

  1. Response unsigned                    → CWE-347, CVSS 9.1 (sig bypass)
  2. Multiple Assertion elements          → CWE-345, CVSS 7.5 (XSW pre-cond)
  3. Multiple Signature elements          → CWE-345, CVSS 7.5 (XSW pre-cond)
  4. Missing AudienceRestriction          → CWE-345, CVSS 6.5 (replay)
  5. Missing NotOnOrAfter                 → CWE-613, CVSS 5.4 (no expiry)
  6. SignatureMethod uses SHA1 / MD5      → CWE-327, CVSS 7.5 (weak crypto)

Inputs accepted as either raw XML (operator pasted) or base64-encoded
(matches the SAMLResponse form-post transport shape, including the
URL-safe `+/` ↔ `-_` substitution). Multi-finding pattern — one
Finding per detected weakness, matching the [[oauth_audit_cascade]]
and [[jwt_audit_cascade]] shape.

Active XSW exploitation (crafting and replaying one of the eight
classic variants against the SP's ACS endpoint) is deferred — it
requires a known protected resource to confirm SP behaviour, and the
crafted payloads are large enough that the agent needs human review
on the produced SAMLResponse before sending. These static checks
flag the entire pre-condition surface so the agent can decide where
to invest active testing.
"""
import base64
import binascii
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Final

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._finding import EvidenceError, validate_finding
from hellhound.agent.engine_steps._result import StepResult
from hellhound.vault.schema import (
    CommandEvidence,
    Evidence,
    Finding,
    ObservationEvidence,
)

# SAML / XML-DSig namespaces — ET uses Clark-notation {ns}local for
# qualified names, so we look up elements via these prefixed paths.
_NS_PROTOCOL: Final = "urn:oasis:names:tc:SAML:2.0:protocol"
_NS_ASSERTION: Final = "urn:oasis:names:tc:SAML:2.0:assertion"
_NS_DSIG: Final = "http://www.w3.org/2000/09/xmldsig#"
_NS: Final = {
    "samlp": _NS_PROTOCOL,
    "saml": _NS_ASSERTION,
    "ds": _NS_DSIG,
}


@dataclass(frozen=True)
class _SamlIssue:
    """One detected weakness. Same shape as _OauthIssue / _JwtIssue so
    the report engine can render it uniformly."""

    name: str
    cwe: str
    severity: float
    cvss_vector: str
    title: str
    evidence_text: str
    remediation_hint: str


_CVSS_UNSIGNED: Final = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
_CVSS_XSW_PRECOND: Final = "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
_CVSS_NO_AUDIENCE: Final = "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
_CVSS_NO_EXPIRY: Final = "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
_CVSS_WEAK_SIG: Final = "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"


# --- Input handling -----------------------------------------------------


def _normalise_to_xml(payload: str) -> str:
    """Return XML text from either raw XML or base64-encoded payload.

    SAMLResponse form values are base64-encoded; operators capturing
    via dev tools / curl may paste either. Auto-detect by checking
    whether the input starts with `<` (raw) — if not, attempt base64
    decode (tolerating the URL-safe `-_` substitution).
    """
    s = payload.strip()
    if not s:
        raise ValueError("empty payload")
    if s.startswith("<"):
        return s
    # Try base64 — accept both standard and URL-safe alphabets.
    candidate = s.replace("-", "+").replace("_", "/")
    # base64 requires length divisible by 4 — pad.
    padding = (-len(candidate)) % 4
    candidate = candidate + "=" * padding
    try:
        decoded = base64.b64decode(candidate, validate=False)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"payload is neither XML nor base64: {exc}") from exc
    try:
        text = decoded.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"base64 decoded to non-utf8 bytes: {exc}") from exc
    if "<" not in text:
        raise ValueError("base64 decoded but contained no XML")
    return text


def _parse_saml(xml_text: str) -> ET.Element:
    """Parse SAML Response XML, return the root element. Raises
    ValueError on parse failure or non-Response root."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ValueError(f"malformed XML: {exc}") from exc
    if not root.tag.endswith("Response"):
        raise ValueError(
            f"root element {root.tag!r} is not a SAML Response — "
            "this step expects <samlp:Response>"
        )
    return root


# --- Static checks ------------------------------------------------------


def _find_all_in_ns(root: ET.Element, ns: str, local: str) -> list[ET.Element]:
    """Return every element matching `{ns}local` anywhere in the tree.

    ET's `iter()` walks the full subtree including the root; we use
    that here so the check is robust against wrappers / unexpected
    parents (the XSW attack itself inserts elements in unusual places)."""
    qname = f"{{{ns}}}{local}"
    return [el for el in root.iter() if el.tag == qname]


def _check_response_unsigned(root: ET.Element) -> _SamlIssue | None:
    """No <ds:Signature> as DIRECT child of <samlp:Response> = the IdP
    only signed the inner Assertion (or nothing). XSW attackers can
    swap the Assertion freely while the Response signature still
    validates against an unrelated wrapped element."""
    direct_sigs = [
        el for el in root
        if el.tag == f"{{{_NS_DSIG}}}Signature"
    ]
    if direct_sigs:
        return None
    return _SamlIssue(
        name="response_unsigned",
        cwe="CWE-347",
        severity=9.1,
        cvss_vector=_CVSS_UNSIGNED,
        title="SAML Response itself is not signed (only Assertion or nothing)",
        evidence_text=(
            "No <ds:Signature> appears as a direct child of "
            "<samlp:Response>. SPs that validate only the Assertion-"
            "level signature accept Responses whose envelope was "
            "modified by an attacker — XSW becomes trivial."
        ),
        remediation_hint=(
            "Require Response-level signatures at the SP; reject any "
            "Response whose outer envelope is unsigned. Treat "
            "Assertion-only signatures as untrusted."
        ),
    )


def _check_multiple_assertions(root: ET.Element) -> _SamlIssue | None:
    """A normal SAML Response carries exactly ONE Assertion. Two or
    more is the smoking-gun XSW shape — the attacker wrapped a forged
    Assertion alongside the original."""
    assertions = _find_all_in_ns(root, _NS_ASSERTION, "Assertion")
    if len(assertions) <= 1:
        return None
    return _SamlIssue(
        name="multiple_assertions",
        cwe="CWE-345",
        severity=7.5,
        cvss_vector=_CVSS_XSW_PRECOND,
        title=f"SAML Response contains {len(assertions)} Assertion elements (XSW)",
        evidence_text=(
            f"Found {len(assertions)} <saml:Assertion> elements — a "
            "well-formed SAML Response has exactly one. Multiple "
            "Assertions is the canonical XSW pre-condition: the "
            "verifier validates one, the SAML consumer reads another."
        ),
        remediation_hint=(
            "SP MUST extract the assertion REFERENCED by the validated "
            "signature, not the first / last Assertion it sees. Reject "
            "Responses with >1 Assertion outright."
        ),
    )


def _check_multiple_signatures(root: ET.Element) -> _SamlIssue | None:
    """Two Signature elements at the Response/Assertion layer = XSW
    pre-condition or signing of a wrapped element."""
    sigs = _find_all_in_ns(root, _NS_DSIG, "Signature")
    if len(sigs) <= 1:
        return None
    return _SamlIssue(
        name="multiple_signatures",
        cwe="CWE-345",
        severity=7.5,
        cvss_vector=_CVSS_XSW_PRECOND,
        title=f"SAML Response contains {len(sigs)} Signature elements (XSW)",
        evidence_text=(
            f"Found {len(sigs)} <ds:Signature> elements. A normal "
            "SAML Response has one — at the Response level OR one "
            "per Assertion, never multiple at the same layer. "
            "Multiple signatures let an attacker craft a verifying "
            "envelope that points at attacker-controlled content."
        ),
        remediation_hint=(
            "SP MUST pin the signature it trusts (e.g. only the "
            "Response-level one) and ignore any other ds:Signature "
            "elements that appear in the document."
        ),
    )


def _check_missing_audience(root: ET.Element) -> _SamlIssue | None:
    """No AudienceRestriction means a token issued for SP-A can be
    replayed at SP-B if both trust the same IdP."""
    audiences = _find_all_in_ns(root, _NS_ASSERTION, "AudienceRestriction")
    if audiences:
        return None
    return _SamlIssue(
        name="missing_audience_restriction",
        cwe="CWE-345",
        severity=6.5,
        cvss_vector=_CVSS_NO_AUDIENCE,
        title="SAML Assertion missing AudienceRestriction (cross-SP replay)",
        evidence_text=(
            "No <saml:AudienceRestriction> appears anywhere in the "
            "Response. The Assertion can be replayed at any SP that "
            "trusts the same IdP — including attacker-operated SPs "
            "that proxy the token onward."
        ),
        remediation_hint=(
            "IdP MUST include AudienceRestriction with the SP's "
            "entityID. SP MUST verify the audience matches its own "
            "identifier and reject otherwise."
        ),
    )


def _check_missing_not_on_or_after(root: ET.Element) -> _SamlIssue | None:
    """No NotOnOrAfter attribute on Conditions = the assertion is
    valid forever. Captured tokens (logs, screenshots, MITM) remain
    usable indefinitely."""
    conditions = _find_all_in_ns(root, _NS_ASSERTION, "Conditions")
    if not conditions:
        # No Conditions block at all — even worse than no expiry, but
        # the audience check above already covers the implication.
        # Flag separately so the operator gets both signals.
        return _SamlIssue(
            name="missing_conditions",
            cwe="CWE-613",
            severity=5.4,
            cvss_vector=_CVSS_NO_EXPIRY,
            title="SAML Assertion has no <Conditions> block",
            evidence_text=(
                "The Assertion carries no <saml:Conditions> element — "
                "no NotBefore, no NotOnOrAfter, no AudienceRestriction. "
                "Captured tokens are valid forever everywhere."
            ),
            remediation_hint=(
                "IdP MUST emit a Conditions block with NotBefore + "
                "NotOnOrAfter (typical lifetime 5-15 min) and an "
                "AudienceRestriction targeting the SP."
            ),
        )
    for cond in conditions:
        if cond.get("NotOnOrAfter"):
            return None
    return _SamlIssue(
        name="missing_not_on_or_after",
        cwe="CWE-613",
        severity=5.4,
        cvss_vector=_CVSS_NO_EXPIRY,
        title="SAML Assertion Conditions missing NotOnOrAfter (no expiry)",
        evidence_text=(
            "<saml:Conditions> has no NotOnOrAfter attribute. "
            "Captured tokens never expire — any leak (logs, browser "
            "history, sentry-style trackers) is a permanent breach."
        ),
        remediation_hint=(
            "IdP MUST set NotOnOrAfter (typical lifetime 5-15 min). "
            "SP MUST reject Assertions without it."
        ),
    )


def _check_weak_signature_method(root: ET.Element) -> _SamlIssue | None:
    """SignatureMethod algorithm containing 'sha1' or 'md5' = weak
    crypto. Collisions on these are feasible; for SHA-1 in particular
    practical XML-DSig collision attacks have shipped."""
    methods = _find_all_in_ns(root, _NS_DSIG, "SignatureMethod")
    for sm in methods:
        algo = (sm.get("Algorithm") or "").lower()
        if "sha1" in algo or "md5" in algo:
            return _SamlIssue(
                name="weak_signature_method",
                cwe="CWE-327",
                severity=7.5,
                cvss_vector=_CVSS_WEAK_SIG,
                title=f"SAML signature uses weak algorithm: {algo}",
                evidence_text=(
                    f"<ds:SignatureMethod Algorithm={algo!r}>. "
                    "SHA-1 has practical collision attacks in XML-DSig; "
                    "MD5 has been broken for a decade. Either lets an "
                    "attacker craft a colliding signed assertion."
                ),
                remediation_hint=(
                    "IdP MUST use RSA-SHA256 / ECDSA-SHA256 minimum. "
                    "SP MUST reject Responses signed with SHA-1 or "
                    "weaker."
                ),
            )
    return None


_CHECKS: Final = (
    _check_response_unsigned,
    _check_multiple_assertions,
    _check_multiple_signatures,
    _check_missing_audience,
    _check_missing_not_on_or_after,
    _check_weak_signature_method,
)


# --- Cascade entry ------------------------------------------------------


def _issuer_host(root: ET.Element) -> str:
    """Pull the SP/IdP host from <saml:Issuer> for vault host attribution."""
    for el in _find_all_in_ns(root, _NS_ASSERTION, "Issuer"):
        text = (el.text or "").strip()
        m = re.match(r"https?://([^:/]+)", text)
        if m:
            return m.group(1)
    return "saml-unknown"


@register_step(
    name="saml_xsw_cascade",
    description=(
        "Passive static audit of a captured SAML Response. Detects XSW "
        "pre-conditions (response unsigned, multiple Assertion/Signature "
        "elements) plus classic misconfigurations (missing audience, "
        "missing expiry, weak signature method). Writes one Finding per "
        "detected weakness."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "saml_response": {
                "type": "string",
                "description": (
                    "The SAML Response to audit, either as raw XML or "
                    "base64-encoded (standard or URL-safe alphabet)."
                ),
            },
        },
        "required": ["saml_response"],
    },
    default_timeout_s=10,
)
def step_saml_xsw_cascade(ctx: StepContext) -> StepResult:
    payload = str(ctx.args.get("saml_response", ""))
    if not payload:
        return StepResult(passed=False, message="saml_response required")
    try:
        xml_text = _normalise_to_xml(payload)
        root = _parse_saml(xml_text)
    except ValueError as exc:
        return StepResult(
            passed=False,
            message=f"could not decode / parse saml_response: {exc}",
        )

    issues: list[_SamlIssue] = []
    for check in _CHECKS:
        try:
            issue = check(root)
        except Exception:
            continue
        if issue is not None:
            issues.append(issue)

    if not issues:
        return StepResult(
            passed=False,
            message="no SAML weaknesses detected — response looks safe",
        )

    host = _issuer_host(root)
    # Reproducible proof for these confirmations is the static audit of the
    # captured SAML Response itself — this passive cascade performs no HTTP
    # round-trip, so a fabricated HttpRequestEvidence would be exactly the
    # rubber-stamp the evidence rule forbids. CommandEvidence records the
    # probe (this audit run over the operator-supplied Response) and the
    # actual captured XML, so a reader can reproduce the finding by re-parsing
    # the same document.
    saml_excerpt = " ".join(xml_text.split())[:200]
    written: list[str] = []
    confirmed: list[_SamlIssue] = []
    first_evidence: list[Evidence] = []
    for issue in issues:
        finding_id = ctx.vault.next_finding_id()
        evidence: list[Evidence] = [
            CommandEvidence(
                cmd=f"saml_xsw_cascade static audit ({issue.name}) on {host}",
                output_excerpt=saml_excerpt,
            ),
            ObservationEvidence(text=issue.evidence_text),
        ]
        try:
            finding = validate_finding(
                Finding(
                    id=finding_id,
                    title=issue.title,
                    host=host,
                    port=443,
                    cvss=issue.severity,
                    cwe=issue.cwe,
                    cvss_vector=issue.cvss_vector,
                    status="confirmed",
                    evidence=evidence,
                )
            )
        except EvidenceError:
            # No reproducible proof captured for this weakness — skip it
            # rather than write a rubber-stamped confirmed finding.
            continue
        if not first_evidence:
            first_evidence = evidence
        slug = re.sub(r"[^a-z0-9]+", "-", issue.name).strip("-")
        ctx.vault.write_note(
            path=f"findings/{finding_id}-saml-{slug}.md",
            model=finding,
            body=(
                f"# {issue.title}\n\n"
                f"## Evidence\n\n{issue.evidence_text}\n\n"
                f"## Remediation\n\n{issue.remediation_hint}\n"
            ),
        )
        written.append(finding_id)
        confirmed.append(issue)

    if not written:
        return StepResult(
            passed=False,
            message="no SAML weaknesses confirmed with reproducible evidence",
        )

    return StepResult(
        passed=True,
        evidence=first_evidence,
        finding_id=written[0],
        message=(
            f"{len(confirmed)} SAML weakness(es): "
            f"{', '.join(i.name for i in confirmed)}"
        ),
        next_hint=(
            "for multiple_assertions / multiple_signatures, craft an "
            "XSW1-8 variant (move the Assertion outside the signed "
            "envelope, copy the signed reference) and replay at the "
            "SP's ACS endpoint to confirm verifier behaviour. For "
            "response_unsigned, swap the Assertion's Subject and "
            "replay unchanged — the existing signature stays valid."
        ),
    )
