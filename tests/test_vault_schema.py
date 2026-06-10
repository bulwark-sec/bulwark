"""Tests for vault note schemas (frontmatter + body parsing)."""
import pytest
from pydantic import ValidationError

from hellhound.vault.schema import (
    CommandEvidence,
    Credential,
    ExploitStep,
    Finding,
    Host,
    HttpRequestEvidence,
    ObservationEvidence,
    Service,
    parse_note,
    serialize_note,
)


def test_finding_frontmatter_round_trip() -> None:
    f = Finding(
        id="F-001",
        title="SQLi in /login",
        host="acme.com",
        port=443,
        cvss=8.1,
        status="confirmed",
        evidence=[
            ObservationEvidence(text="curl ... returned 200 with sqlmap payload"),
        ],
    )
    text = serialize_note(f, body="Long SQLi description...")
    parsed_meta, parsed_body = parse_note(text, Finding)
    assert parsed_meta == f
    assert parsed_body.strip() == "Long SQLi description..."


def test_finding_status_validation() -> None:
    with pytest.raises(ValidationError):
        Finding(
            id="F-002",
            title="x",
            host="h",
            port=80,
            cvss=1.0,
            status="weird-status",  # type: ignore[arg-type]
        )


def test_host_minimal() -> None:
    h = Host(hostname="sub.acme.com", ip="203.0.113.5", alive=True)
    assert h.alive is True
    assert h.tech_stack == []


def test_service_required_fields() -> None:
    s = Service(host="sub.acme.com", port=443, protocol="tcp", service="https")
    assert s.banner is None


def test_parse_note_missing_frontmatter_raises() -> None:
    with pytest.raises(ValueError, match="frontmatter"):
        parse_note("just body, no front matter", Finding)


def test_round_trip_preserves_dashes_in_body() -> None:
    """Body containing `---` (e.g. markdown horizontal rules) must survive round-trip."""
    f = Finding(id="F-010", title="x", host="h", port=80, cvss=1.0, status="candidate")
    body = "before\n---\nafter"
    text = serialize_note(f, body=body)
    _, parsed_body = parse_note(text, Finding)
    assert parsed_body.strip() == body


def test_finding_id_rejects_too_few_digits() -> None:
    with pytest.raises(ValidationError):
        Finding(id="F-01", title="x", host="h", port=80, cvss=1.0, status="candidate")


def test_finding_cvss_accepts_boundaries() -> None:
    Finding(id="F-011", title="x", host="h", port=80, cvss=0.0, status="candidate")
    Finding(id="F-012", title="x", host="h", port=80, cvss=10.0, status="candidate")
    with pytest.raises(ValidationError):
        Finding(id="F-013", title="x", host="h", port=80, cvss=10.1, status="candidate")


def test_credential_minimal() -> None:
    from hellhound.vault.schema import Credential

    c = Credential(host="acme.com", service="ssh", username="root")
    assert c.password is None
    assert c.hash is None
    assert c.source == "other"
    assert c.verified is False


def test_credential_full() -> None:
    from hellhound.vault.schema import Credential

    c = Credential(
        host="acme.com",
        service="ssh",
        port=22,
        username="admin",
        password="admin123",
        source="default-creds",
        verified=True,
    )
    assert c.port == 22
    assert c.password == "admin123"
    assert c.source == "default-creds"


def test_credential_invalid_source_rejected() -> None:
    from hellhound.vault.schema import Credential

    with pytest.raises(ValidationError):
        Credential(
            host="h",
            service="ssh",
            username="u",
            source="nope",  # type: ignore[arg-type]
        )


def test_credential_round_trip() -> None:
    from hellhound.vault.schema import Credential

    c = Credential(
        host="acme.com",
        service="ftp",
        port=21,
        username="anonymous",
        password="",
        source="default-creds",
        verified=True,
    )
    text = serialize_note(c, body="Anonymous FTP enabled.")
    parsed_meta, parsed_body = parse_note(text, Credential)
    assert parsed_meta == c
    assert parsed_body.strip() == "Anonymous FTP enabled."


def test_finding_completeness_rejects_empty_evidence() -> None:
    """A Finding with empty evidence must be flagged incomplete."""
    f = Finding(
        id="F-001",
        title="SQLi in /search",
        host="172.20.0.1",
        port=3030,
        cvss=7.5,
        status="confirmed",
        evidence=[],
    )
    errors = f.completeness_errors()
    assert len(errors) == 1
    assert "evidence" in errors[0].lower()


def test_finding_completeness_accepts_with_evidence() -> None:
    """A Finding with non-empty evidence is complete. Uses HTTP evidence
    because status='confirmed' requires reproducible proof (post-v4.5)."""
    f = Finding(
        id="F-001",
        title="SQLi in /search",
        host="172.20.0.1",
        port=3030,
        cvss=7.5,
        status="confirmed",
        evidence=[
            HttpRequestEvidence(method="GET", url="/search?q=' OR 1=1",
                                status=200, excerpt="all rows returned"),
        ],
    )
    assert f.completeness_errors() == []


def test_host_completeness_rejects_alive_none() -> None:
    """A Host where alive was never set (None) is flagged incomplete."""
    h = Host(hostname="juice-shop", ip="172.20.0.1")
    # alive defaults to None per the V0.5 schema change.
    assert h.alive is None
    errors = h.completeness_errors()
    assert len(errors) == 1
    assert "alive" in errors[0].lower()


def test_credential_completeness_rejects_no_secret() -> None:
    """A Credential with neither password nor hash is just a username."""
    c = Credential(host="x", service="ssh", username="root", source="other")
    errors = c.completeness_errors()
    assert len(errors) == 1
    assert "password" in errors[0].lower() or "hash" in errors[0].lower()


def test_finding_completeness_rejects_whitespace_only_evidence() -> None:
    """Legacy compat: a whitespace-only string evidence (pre-T161 vault file)
    is treated as empty by the field validator."""
    f = Finding(
        id="F-001", title="x", host="h", port=80, cvss=1.0,
        status="confirmed", evidence="   \n\t  ",  # type: ignore[arg-type]
    )
    errors = f.completeness_errors()
    assert len(errors) == 1
    assert "evidence" in errors[0].lower()


def test_service_completeness_no_extra_constraints() -> None:
    """Service intentionally has no completeness constraints beyond pydantic.

    Spec decision (docs/superpowers/specs/2026-05-03-stabilization-design.md):
    Service relies on required fields alone. Don't add an override without
    updating the spec.
    """
    s = Service(host="h", port=80, protocol="tcp", service="http")
    assert s.completeness_errors() == []


def test_credential_completeness_rejects_empty_string_password() -> None:
    """Strict V0.5 policy: password='' or whitespace-only is treated as no secret."""
    c = Credential(
        host="x", service="ssh", username="root",
        password="", source="other",
    )
    errors = c.completeness_errors()
    assert len(errors) == 1
    assert "non-empty" in errors[0].lower() or "password" in errors[0].lower()


def test_credential_completeness_accepts_real_password() -> None:
    """A non-empty password makes the credential complete."""
    c = Credential(
        host="x", service="ssh", username="root",
        password="hunter2", source="default-creds",
    )
    assert c.completeness_errors() == []


# --- Evidence schema (T161 — multi-signal corroboration) -----------------


def test_finding_accepts_http_request_evidence() -> None:
    """New schema: evidence is a list of structured Evidence entries."""
    f = Finding(
        id="F-001", title="SQLi", host="x", port=80, cvss=7.5,
        status="confirmed",
        evidence=[
            HttpRequestEvidence(
                method="GET",
                url="/search?q=' OR 1=1",
                status=200,
                excerpt="<html>all rows returned</html>",
            ),
        ],
    )
    assert len(f.evidence) == 1
    ev = f.evidence[0]
    assert ev.kind == "http_request"
    assert isinstance(ev, HttpRequestEvidence)
    assert ev.method == "GET"
    assert ev.status == 200


def test_finding_accepts_command_evidence() -> None:
    f = Finding(
        id="F-001", title="X", host="x", port=80, cvss=5.0,
        status="confirmed",
        evidence=[CommandEvidence(cmd="sqlmap -u ...",
                                  output_excerpt="tautology confirmed")],
    )
    assert f.evidence[0].kind == "command"
    assert isinstance(f.evidence[0], CommandEvidence)
    assert f.evidence[0].cmd == "sqlmap -u ..."


def test_finding_accepts_observation_evidence() -> None:
    f = Finding(
        id="F-001", title="X", host="x", port=80, cvss=5.0,
        status="confirmed",
        evidence=[ObservationEvidence(
            text="Same path returns 404 unauth, 200 auth.",
        )],
    )
    assert f.evidence[0].kind == "observation"


def test_finding_accepts_browser_session_evidence() -> None:
    """v5.8 — Playwright-driven browser sessions surface as their own
    Evidence kind so DOM-context findings have a dedicated container."""
    from hellhound.vault.schema import BrowserSessionEvidence
    f = Finding(
        id="F-001", title="DOM XSS on /search", host="x", port=443, cvss=7.5,
        status="confirmed",
        evidence=[BrowserSessionEvidence(
            url="https://target/search#q=<svg/onload=alert(1)>",
            cookies={"sessionid": "abcd1234"},
            console_log=["payload triggered", "Uncaught Error: blocked"],
            network_log=["GET /search 200", "POST /api/log 204"],
        )],
    )
    ev = f.evidence[0]
    assert ev.kind == "browser_session"
    assert ev.url.endswith("alert(1)>")
    assert ev.cookies["sessionid"] == "abcd1234"
    assert len(ev.console_log) == 2


def test_browser_session_evidence_optional_fields_default_empty() -> None:
    """Cookies / console_log / network_log default to empty containers so a
    minimal screenshot-only run still serialises without ceremony."""
    from hellhound.vault.schema import BrowserSessionEvidence
    ev = BrowserSessionEvidence(url="https://target/page")
    assert ev.cookies == {}
    assert ev.console_log == []
    assert ev.network_log == []


def test_browser_session_evidence_round_trips_through_finding() -> None:
    """The discriminated union must pick `browser_session` correctly when
    Finding is reconstructed from a dict — confirms wiring."""
    from hellhound.vault.schema import BrowserSessionEvidence
    payload = {
        "id": "F-009", "title": "x", "host": "h", "port": 443, "cvss": 6.0,
        "status": "confirmed",
        "evidence": [{
            "kind": "browser_session",
            "url": "https://target/x",
            "cookies": {"a": "b"},
            "console_log": ["one"],
            "network_log": [],
        }],
    }
    f = Finding.model_validate(payload)
    assert isinstance(f.evidence[0], BrowserSessionEvidence)
    assert f.evidence[0].cookies == {"a": "b"}


def test_finding_accepts_multiple_evidence_entries() -> None:
    """Multi-signal corroboration: HTTP request + supporting observation."""
    f = Finding(
        id="F-001", title="X", host="x", port=80, cvss=8.0,
        status="confirmed",
        evidence=[
            HttpRequestEvidence(method="GET", url="/p", status=200,
                                excerpt="smoking gun"),
            ObservationEvidence(
                text="Reproduced 3 times across different sessions.",
            ),
            CommandEvidence(cmd="nuclei -t cves/...",
                            output_excerpt="[high] CVE-2025-XXXX"),
        ],
    )
    assert len(f.evidence) == 3
    kinds = [e.kind for e in f.evidence]
    assert kinds == ["http_request", "observation", "command"]


def test_finding_legacy_string_evidence_wraps_into_observation() -> None:
    """Backward compat: pre-T161 vaults stored evidence as a string. The
    field validator wraps it in [ObservationEvidence(text=string)] so old
    notes still load and old write_note calls don't fail."""
    f = Finding(
        id="F-001", title="x", host="h", port=80, cvss=1.0,
        status="confirmed",
        evidence="curl /admin returns 200 with the panel",  # type: ignore[arg-type]
    )
    assert len(f.evidence) == 1
    assert f.evidence[0].kind == "observation"
    # The wrapped Observation has .text with the original string.
    text_value = getattr(f.evidence[0], "text", "")
    assert "curl /admin" in text_value


def test_finding_legacy_empty_string_yields_empty_list() -> None:
    """Empty string → empty list (still triggers completeness_errors)."""
    f = Finding(
        id="F-001", title="x", host="h", port=80, cvss=1.0,
        status="confirmed", evidence="",  # type: ignore[arg-type]
    )
    assert f.evidence == []
    errors = f.completeness_errors()
    assert errors and "evidence" in errors[0].lower()


def test_finding_completeness_rejects_empty_list() -> None:
    f = Finding(
        id="F-001", title="x", host="h", port=80, cvss=1.0,
        status="confirmed", evidence=[],
    )
    errors = f.completeness_errors()
    assert errors and "evidence" in errors[0].lower()


def test_finding_completeness_accepts_single_evidence() -> None:
    """Single REPRODUCIBLE evidence entry (http with status) is sufficient
    for status='confirmed'. Observations alone require status='candidate'."""
    f = Finding(
        id="F-001", title="x", host="h", port=80, cvss=1.0,
        status="confirmed",
        evidence=[HttpRequestEvidence(method="GET", url="/x", status=200)],
    )
    assert f.completeness_errors() == []


def test_finding_evidence_round_trips_through_yaml() -> None:
    """The new structure must serialize and parse back cleanly so vaults
    can be reloaded between runs."""
    f = Finding(
        id="F-002", title="dir listing", host="h", port=80, cvss=5.3,
        status="confirmed",
        evidence=[
            HttpRequestEvidence(method="GET", url="/ftp/", status=200,
                                excerpt="<title>listing</title>"),
        ],
    )
    text = serialize_note(f, "## body")
    parsed, _ = parse_note(text, Finding)
    assert parsed == f
    ev = parsed.evidence[0]
    assert isinstance(ev, HttpRequestEvidence)
    assert ev.url == "/ftp/"


def test_finding_unknown_evidence_kind_rejected() -> None:
    """Discriminated union: a kind not in the registry must be rejected.
    Goes through model_validate because mypy can't represent invalid kinds
    via the typed constructors — that's the whole point of the test."""
    with pytest.raises(ValidationError):
        Finding.model_validate({
            "id": "F-001", "title": "x", "host": "h", "port": 80,
            "cvss": 1.0, "status": "confirmed",
            "evidence": [{"kind": "made_up_kind", "stuff": "data"}],
        })


# --- Sprint 6: Finding.cwe + Finding.cvss_vector ------------------------


def test_finding_accepts_cwe_field() -> None:
    f = Finding(
        id="F-001", title="SQLi", host="x", port=80, cvss=7.5,
        status="confirmed",
        evidence=[ObservationEvidence(text="ev")],
        cwe="CWE-89",
    )
    assert f.cwe == "CWE-89"


def test_finding_cwe_pattern_validated() -> None:
    """`cwe` must match CWE-<digits> when set. Unknown ids are still
    accepted at the pattern level — the report engine handles unknown
    by falling back to the generic remediation."""
    with pytest.raises(ValidationError):
        Finding(
            id="F-001", title="x", host="h", port=80, cvss=1.0,
            status="confirmed",
            evidence=[ObservationEvidence(text="ev")],
            cwe="not-a-cwe-id",
        )


def test_finding_cwe_optional_and_defaults_to_none() -> None:
    f = Finding(
        id="F-001", title="x", host="h", port=80, cvss=1.0,
        status="confirmed",
        evidence=[ObservationEvidence(text="ev")],
    )
    assert f.cwe is None


def test_finding_accepts_cvss_vector() -> None:
    f = Finding(
        id="F-001", title="x", host="h", port=80, cvss=9.8,
        status="confirmed",
        evidence=[ObservationEvidence(text="ev")],
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    )
    assert f.cvss_vector == "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def test_finding_cwe_and_vector_round_trip_through_yaml() -> None:
    f = Finding(
        id="F-001", title="SQLi", host="h", port=80, cvss=7.5,
        status="confirmed",
        evidence=[ObservationEvidence(text="ev")],
        cwe="CWE-89",
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    )
    text = serialize_note(f, "## body")
    parsed, _ = parse_note(text, Finding)
    assert parsed == f
    assert parsed.cwe == "CWE-89"
    assert parsed.cvss_vector == "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"


# --- v3.6: ExploitStep + Finding.exploitation_chain ---------------------


def test_exploit_step_minimal_fields() -> None:
    step = ExploitStep(step=1, description="probe LFI param", tool="http")
    assert step.step == 1
    assert step.description == "probe LFI param"
    assert step.tool == "http"
    assert step.evidence_ref is None


def test_exploit_step_with_evidence_ref() -> None:
    step = ExploitStep(
        step=2, description="cracked admin hash", tool="crack_hash",
        evidence_ref="evidence[0]",
    )
    assert step.evidence_ref == "evidence[0]"


# --- BUG-008: evidence_ref must accept int (LLM intuitively passes index) ---


def test_exploit_step_accepts_int_evidence_ref() -> None:
    """Int means 0-based index into the parent Finding's evidence list."""
    step = ExploitStep(
        step=1, description="confirmed via OOB callback", tool="confirm_cmd_injection",
        evidence_ref=0,
    )
    assert step.evidence_ref == 0


def test_exploit_step_accepts_str_evidence_ref_unchanged() -> None:
    """Backward compat: existing str refs still work."""
    step = ExploitStep(
        step=1, description="x", tool="t",
        evidence_ref="evidence[2]",
    )
    assert step.evidence_ref == "evidence[2]"


def test_finding_exploitation_chain_with_int_refs_round_trips() -> None:
    """End-to-end: Finding with int evidence_refs validates + round-trips."""
    f = Finding(
        id="F-001", title="x", host="h", port=80, cvss=5.0, status="confirmed",
        evidence=[
            ObservationEvidence(text="step 1 evidence"),
            ObservationEvidence(text="step 2 evidence"),
        ],
        exploitation_chain=[
            ExploitStep(step=1, description="step 1", tool="http", evidence_ref=0),
            ExploitStep(step=2, description="step 2", tool="http", evidence_ref=1),
        ],
    )
    assert f.exploitation_chain is not None
    assert f.exploitation_chain[0].evidence_ref == 0
    assert f.exploitation_chain[1].evidence_ref == 1


def test_finding_exploitation_chain_optional() -> None:
    """Findings without exploitation_chain still validate (backward compat)."""
    f = Finding(
        id="F-001", title="x", host="h", port=80, cvss=5.0, status="confirmed",
        evidence=[],
    )
    assert f.exploitation_chain is None


def test_finding_exploitation_chain_populated() -> None:
    f = Finding(
        id="F-001", title="x", host="h", port=80, cvss=5.0, status="confirmed",
        evidence=[],
        exploitation_chain=[
            ExploitStep(step=1, description="recon", tool="recon"),
            ExploitStep(step=2, description="exploit", tool="http"),
        ],
    )
    assert f.exploitation_chain is not None
    assert len(f.exploitation_chain) == 2
    assert f.exploitation_chain[0].tool == "recon"


def test_credential_source_ntlm_relay_accepted() -> None:
    """Adding 'ntlm-relay' to CredentialSource lets cert-PFX creds persist."""
    from hellhound.vault.schema import Credential

    c = Credential(
        host="10.10.10.10",
        service="smb",
        port=445,
        username="DC01$",
        hash="MIIKbase64encodedpfx==",
        source="ntlm-relay",
        verified=True,
    )
    assert c.source == "ntlm-relay"
    assert c.hash == "MIIKbase64encodedpfx=="
