"""Tests for the deterministic propagation rules.

Rules turn a confirmed Finding into Suggestions the AgentLoop surfaces
as `propagation.suggested` events + audit entries. Pure logic — no
LLM, no sandbox, no network."""
import pytest

from hellhound.vault.schema import Finding, HttpRequestEvidence


def _make_finding(
    *,
    fid: str = "F-001",
    cwe: str | None = "CWE-79",
    status: str = "confirmed",
    host: str = "target.local",
    port: int = 443,
    cvss: float = 8.5,
    title: str = "example",
) -> Finding:
    return Finding(
        id=fid,
        title=title,
        host=host,
        port=port,
        cvss=cvss,
        status=status,  # type: ignore[arg-type]
        cwe=cwe,
        evidence=[
            HttpRequestEvidence(method="GET", url="/x", status=200, excerpt="ok"),
        ],
    )


# --- Registry shape ------------------------------------------------------


def test_registry_has_five_rules() -> None:
    from hellhound.agent.propagation import RULES
    names = {r.name for r in RULES}
    assert names == {
        "xss_to_session_theft",
        "ssrf_to_imds",
        "file_read_secrets_hunt",
        "default_creds_horizontal_spray",
        # EXPLOIT-3 — weaponize-first routing rule.
        "weaponize_with_playbook",
    }


# --- XSS rule ------------------------------------------------------------


def test_xss_rule_fires_on_confirmed_cwe79() -> None:
    from hellhound.agent.propagation import evaluate_propagation
    f = _make_finding(cwe="CWE-79", status="confirmed")
    sugs = evaluate_propagation(f)
    assert any(s.rule_name == "xss_to_session_theft" for s in sugs)


def test_xss_rule_skips_candidate_status() -> None:
    """status='candidate' is not strong enough to propagate — only
    confirmed findings produce suggestions, otherwise low-quality LLM
    speculation would spam the agent."""
    from hellhound.agent.propagation import evaluate_propagation
    f = _make_finding(cwe="CWE-79", status="candidate")
    sugs = evaluate_propagation(f)
    assert not any(s.rule_name == "xss_to_session_theft" for s in sugs)


def test_xss_rule_skips_other_cwes() -> None:
    from hellhound.agent.propagation import evaluate_propagation
    f = _make_finding(cwe="CWE-89", status="confirmed")  # SQLi
    sugs = evaluate_propagation(f)
    assert not any(s.rule_name == "xss_to_session_theft" for s in sugs)


def test_xss_suggestion_includes_target_origin() -> None:
    from hellhound.agent.propagation import evaluate_propagation
    f = _make_finding(cwe="CWE-79", status="confirmed", host="foo.test", port=8443)
    sugs = evaluate_propagation(f)
    xss = next(s for s in sugs if s.rule_name == "xss_to_session_theft")
    assert "foo.test" in xss.cascade_hint
    assert "8443" in xss.cascade_hint


def test_xss_rule_fires_on_cwe80_dom_xss_family() -> None:
    """The XSS family covers CWE-79 (generic) plus 80, 83, 87 (variants).
    All should propagate — the weaponization is identical."""
    from hellhound.agent.propagation import evaluate_propagation
    for cwe in ("CWE-80", "CWE-83", "CWE-87"):
        f = _make_finding(cwe=cwe, status="confirmed")
        sugs = evaluate_propagation(f)
        assert any(s.rule_name == "xss_to_session_theft" for s in sugs), cwe


# --- SSRF rule -----------------------------------------------------------


def test_ssrf_rule_fires_on_confirmed_cwe918() -> None:
    from hellhound.agent.propagation import evaluate_propagation
    f = _make_finding(cwe="CWE-918", status="confirmed")
    sugs = evaluate_propagation(f)
    assert any(s.rule_name == "ssrf_to_imds" for s in sugs)


def test_ssrf_rule_mentions_all_three_cloud_imds() -> None:
    """Reasoning must name AWS + GCP + Azure so the agent knows the
    rule isn't AWS-only — Azure especially is easy to forget."""
    from hellhound.agent.propagation import evaluate_propagation
    f = _make_finding(cwe="CWE-918", status="confirmed")
    sugs = evaluate_propagation(f)
    ssrf = next(s for s in sugs if s.rule_name == "ssrf_to_imds")
    assert "AWS" in ssrf.reasoning
    assert "GCP" in ssrf.reasoning
    assert "Azure" in ssrf.reasoning


# --- File-read rule ------------------------------------------------------


def test_file_read_rule_fires_on_cwe22_path_traversal() -> None:
    from hellhound.agent.propagation import evaluate_propagation
    f = _make_finding(cwe="CWE-22", status="confirmed")
    sugs = evaluate_propagation(f)
    assert any(s.rule_name == "file_read_secrets_hunt" for s in sugs)


def test_file_read_rule_fires_on_cwe611_xxe() -> None:
    """XXE external-entity reads files the same way LFI does — same
    secrets-hunt suggestion applies."""
    from hellhound.agent.propagation import evaluate_propagation
    f = _make_finding(cwe="CWE-611", status="confirmed")
    sugs = evaluate_propagation(f)
    assert any(s.rule_name == "file_read_secrets_hunt" for s in sugs)


def test_file_read_suggestion_mentions_env_and_aws_creds() -> None:
    from hellhound.agent.propagation import evaluate_propagation
    f = _make_finding(cwe="CWE-22", status="confirmed")
    sugs = evaluate_propagation(f)
    hint = next(s for s in sugs if s.rule_name == "file_read_secrets_hunt").cascade_hint
    assert ".env" in hint
    assert ".aws" in hint or "aws" in hint.lower()
    assert ".git" in hint


# --- Default-creds rule --------------------------------------------------


def test_default_creds_rule_fires_on_cwe1392() -> None:
    from hellhound.agent.propagation import evaluate_propagation
    f = _make_finding(cwe="CWE-1392", status="confirmed")
    sugs = evaluate_propagation(f)
    assert any(s.rule_name == "default_creds_horizontal_spray" for s in sugs)


def test_default_creds_rule_fires_on_cwe798_hardcoded() -> None:
    from hellhound.agent.propagation import evaluate_propagation
    f = _make_finding(cwe="CWE-798", status="confirmed")
    sugs = evaluate_propagation(f)
    assert any(s.rule_name == "default_creds_horizontal_spray" for s in sugs)


def test_default_creds_suggestion_mentions_horizontal_spray() -> None:
    from hellhound.agent.propagation import evaluate_propagation
    f = _make_finding(cwe="CWE-1392", status="confirmed")
    sug = next(s for s in evaluate_propagation(f)
               if s.rule_name == "default_creds_horizontal_spray")
    # Either the hint names hydra explicitly or the reasoning mentions
    # spraying — both shapes are acceptable for the agent to read.
    assert "hydra" in sug.cascade_hint.lower() or "spray" in sug.reasoning.lower()


# --- Aggregator behaviour ------------------------------------------------


def test_evaluate_propagation_empty_for_unrelated_cwe() -> None:
    from hellhound.agent.propagation import evaluate_propagation
    f = _make_finding(cwe="CWE-89", status="confirmed")  # SQLi — no rule yet
    assert evaluate_propagation(f) == []


def test_evaluate_propagation_empty_when_cwe_unset() -> None:
    from hellhound.agent.propagation import evaluate_propagation
    f = _make_finding(cwe=None, status="confirmed")
    assert evaluate_propagation(f) == []


def test_evaluate_propagation_empty_when_status_not_confirmed() -> None:
    """All four seed rules require confirmed status — surfacing
    suggestions for `candidate` findings would push the agent to spend
    budget on dead-end speculation."""
    from hellhound.agent.propagation import evaluate_propagation
    for status in ("candidate", "not_exploitable", "false_positive"):
        f = _make_finding(cwe="CWE-79", status=status)
        assert evaluate_propagation(f) == [], status


def test_evaluate_propagation_isolates_buggy_rule(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A factory that raises must not crash the propagation pass — one
    bad rule shouldn't deny the agent the suggestions from the others."""
    from hellhound.agent import propagation as prop_mod

    def _boom(_f: Finding) -> "prop_mod.Suggestion | None":
        raise RuntimeError("boom")

    bad_rule = prop_mod.Rule(
        name="boom",
        predicate=lambda _f: True,
        factory=_boom,
    )
    monkeypatch.setattr(prop_mod, "RULES", [bad_rule, *prop_mod.RULES])
    f = _make_finding(cwe="CWE-79", status="confirmed")
    sugs = prop_mod.evaluate_propagation(f)
    assert any(s.rule_name == "xss_to_session_theft" for s in sugs)


def test_suggestion_has_required_fields() -> None:
    from hellhound.agent.propagation import evaluate_propagation
    f = _make_finding(cwe="CWE-918", status="confirmed", fid="F-042")
    sugs = evaluate_propagation(f)
    assert len(sugs) == 1
    s = sugs[0]
    assert s.trigger_finding_id == "F-042"
    assert s.rule_name
    assert s.title
    assert s.reasoning
    assert s.cascade_hint
    assert 0.0 <= s.severity_hint <= 10.0


def test_format_suggestion_for_agent_includes_finding_id_and_hint() -> None:
    """The format helper produces the text block the loop injects (or
    the UI surfaces). Must reference the trigger so the agent can
    correlate to the finding it just wrote."""
    from hellhound.agent.propagation import (
        evaluate_propagation,
        format_suggestion_for_agent,
    )
    f = _make_finding(cwe="CWE-918", status="confirmed", fid="F-123")
    sug = evaluate_propagation(f)[0]
    text = format_suggestion_for_agent(sug)
    assert "F-123" in text
    assert sug.title in text
    assert sug.cascade_hint in text


# --- EXPLOIT-3: weaponize_with_playbook rule -----------------------------


def _weaponize(f: Finding):  # type: ignore[no-untyped-def]
    from hellhound.agent.propagation import evaluate_propagation
    return next(
        (s for s in evaluate_propagation(f) if s.rule_name == "weaponize_with_playbook"),
        None,
    )


def test_weaponize_rule_fires_on_cve_in_title_even_when_candidate() -> None:
    """A freshly identified CVE (status=candidate) is exactly when we want
    to push the chain playbook — unlike the CWE-family rules, this fires on
    candidate too."""
    f = _make_finding(
        cwe=None, status="candidate",
        title="CVE-2025-29927 Next.js middleware auth bypass",
    )
    sug = _weaponize(f)
    assert sug is not None
    assert 'run_playbook(name="nextjs_middleware_bypass"' in sug.cascade_hint


def test_weaponize_rule_routes_pickle_keyword_to_ml_playbook() -> None:
    f = _make_finding(status="confirmed", cwe=None,
                      title="Unsafe model pickle load via __reduce__")
    sug = _weaponize(f)
    assert sug is not None
    assert 'run_playbook(name="ml_pickle_rce"' in sug.cascade_hint


def test_weaponize_rule_cwe_fallback_when_no_keyword() -> None:
    """CWE-502 (deserialization) with no recognizable keyword still routes
    to the pickle chain via the CWE fallback table."""
    f = _make_finding(status="confirmed", cwe="CWE-502", title="deserialization issue")
    sug = _weaponize(f)
    assert sug is not None
    assert 'run_playbook(name="ml_pickle_rce"' in sug.cascade_hint


def test_weaponize_rule_title_keyword_beats_cwe() -> None:
    """A precise CVE keyword wins over a coarser CWE that maps elsewhere."""
    f = _make_finding(
        status="confirmed", cwe="CWE-502",  # would map to ml_pickle_rce
        title="CVE-2025-29927 x-middleware-subrequest bypass",
    )
    sug = _weaponize(f)
    assert sug is not None
    assert 'name="nextjs_middleware_bypass"' in sug.cascade_hint


def test_weaponize_hint_carries_target_host_and_port() -> None:
    f = _make_finding(
        status="candidate", cwe=None, host="10.129.17.119", port=3000,
        title="lfi in page= param",
    )
    sug = _weaponize(f)
    assert sug is not None
    assert 'run_playbook(name="lfi_exploit"' in sug.cascade_hint
    assert "10.129.17.119:3000" in sug.cascade_hint


def test_weaponize_rule_skips_dead_findings() -> None:
    for status in ("not_exploitable", "false_positive"):
        f = _make_finding(status=status, cwe="CWE-502", title="pickle rce")
        assert _weaponize(f) is None, status


def test_weaponize_rule_silent_on_unmappable_finding() -> None:
    f = _make_finding(status="confirmed", cwe="CWE-89", title="sql injection in id")
    assert _weaponize(f) is None
