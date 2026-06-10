"""Tests for the proactive chain reasoner.

Covers the pure logic (compactor + parsing + filters + finding builder) so
the AgentLoop integration only has to validate the hook itself, not the
probe's reasoning surface.
"""
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.chain_reasoner import (
    CHAIN_TITLE_PREFIX,
    ChainHypothesis,
    compact_prior_findings,
    hypothesis_to_finding,
    probe_chains,
    summarize_finding,
)
from hellhound.llm.base import Response, TextBlock, Usage
from hellhound.vault.schema import (
    CommandEvidence,
    ExploitStep,
    Finding,
    HttpRequestEvidence,
    ObservationEvidence,
)

# --- Fixtures -----------------------------------------------------------


def _make_finding(
    n: int,
    *,
    cvss: float = 5.0,
    cwe: str | None = "CWE-89",
    evidence: list[Any] | None = None,
    chain: list[ExploitStep] | None = None,
    host: str = "10.10.10.10",
    title: str | None = None,
) -> Finding:
    return Finding(
        id=f"F-{n:03d}",
        title=title or f"finding {n}",
        host=host,
        port=80,
        cvss=cvss,
        status="candidate",
        cwe=cwe,
        evidence=evidence or [ObservationEvidence(text=f"obs {n}")],
        exploitation_chain=chain,
    )


def _llm_returning(text: str) -> MagicMock:
    """LLMClient mock whose complete() returns one TextBlock with `text`."""
    llm = MagicMock()
    llm.complete.return_value = Response(
        content=[TextBlock(text=text)],
        stop_reason="end_turn",
        usage=Usage(),
    )
    return llm


def _llm_raising(exc: Exception) -> MagicMock:
    llm = MagicMock()
    llm.complete.side_effect = exc
    return llm


# --- summarize_finding --------------------------------------------------


def test_summarize_finding_includes_id_title_cvss_status_host() -> None:
    f = _make_finding(1, cvss=7.5, title="SQLi on /login")
    s = summarize_finding(f)
    assert "F-001" in s
    assert "SQLi on /login" in s
    assert "7.5" in s
    assert "candidate" in s
    assert "10.10.10.10:80" in s


def test_summarize_finding_includes_cwe_when_set() -> None:
    f = _make_finding(1, cwe="CWE-89")
    assert "CWE-89" in summarize_finding(f)


def test_summarize_finding_omits_cwe_line_when_none() -> None:
    f = _make_finding(1, cwe=None)
    assert "cwe=" not in summarize_finding(f)


def test_summarize_finding_evidence_excerpt_in_full_mode() -> None:
    f = _make_finding(1, evidence=[ObservationEvidence(text="secret leak in JS")])
    out = summarize_finding(f, brief=False)
    assert "secret leak in JS" in out


def test_summarize_finding_omits_evidence_in_brief_mode() -> None:
    f = _make_finding(1, evidence=[ObservationEvidence(text="should not show")])
    assert "should not show" not in summarize_finding(f, brief=True)


def test_summarize_finding_excerpt_truncated_on_long_evidence() -> None:
    huge = "x" * 5_000
    f = _make_finding(1, evidence=[ObservationEvidence(text=huge)])
    out = summarize_finding(f, brief=False)
    # ellipsis marks truncation; raw 5000-char run must NOT appear in full
    assert "…" in out
    assert huge not in out


def test_summarize_finding_handles_http_evidence_excerpt() -> None:
    f = _make_finding(
        1,
        evidence=[HttpRequestEvidence(url="/admin", excerpt="HTTP/1.1 200 OK")],
    )
    assert "HTTP/1.1 200 OK" in summarize_finding(f, brief=False)


def test_summarize_finding_handles_command_evidence_excerpt() -> None:
    f = _make_finding(
        1,
        evidence=[CommandEvidence(cmd="nmap", output_excerpt="22/tcp open ssh")],
    )
    assert "22/tcp open ssh" in summarize_finding(f, brief=False)


def test_summarize_finding_mentions_documented_chain_when_present() -> None:
    chain = [
        ExploitStep(step=1, description="probe ABC", tool="http"),
        ExploitStep(step=2, description="exploit DEF", tool="sqlmap_run"),
    ]
    f = _make_finding(1, chain=chain)
    out = summarize_finding(f, brief=True)
    assert "documented_chain" in out
    assert "probe ABC" in out


# --- compact_prior_findings --------------------------------------------


def test_compact_prior_returns_placeholder_when_empty() -> None:
    s = compact_prior_findings([])
    # the placeholder must say there are none, in a way the LLM won't confuse
    # with a real finding line
    assert "none" in s.lower()
    assert "F-" not in s


def test_compact_prior_lists_each_finding_one_per_block() -> None:
    fs = [_make_finding(i) for i in (1, 2, 3)]
    s = compact_prior_findings(fs)
    for f in fs:
        assert f.id in s


def test_compact_prior_keeps_most_recent_when_over_cap() -> None:
    fs = [_make_finding(i) for i in range(1, 51)]  # 50 findings
    s = compact_prior_findings(fs)
    # most-recent 40 → F-011..F-050 kept, F-001..F-010 dropped
    assert "F-050" in s
    assert "F-011" in s
    assert "F-010" not in s
    assert "F-001" not in s


def test_compact_prior_sorts_by_finding_id_int() -> None:
    fs = [_make_finding(10), _make_finding(1), _make_finding(5)]
    s = compact_prior_findings(fs)
    assert s.find("F-001") < s.find("F-005") < s.find("F-010")


# --- probe_chains: short-circuits + LLM call shape ---------------------


def test_probe_returns_empty_when_no_prior_findings() -> None:
    llm = MagicMock()
    out = probe_chains([], _make_finding(1), llm=llm, model="small")
    assert out == []
    llm.complete.assert_not_called()


def test_probe_calls_llm_with_system_and_compact_user_message() -> None:
    prior = [_make_finding(1, title="email enum")]
    new = _make_finding(2, title="IDOR on /reset")
    llm = _llm_returning('{"chains": []}')

    probe_chains(prior, new, llm=llm, model="small")

    llm.complete.assert_called_once()
    kwargs = llm.complete.call_args.kwargs
    assert "chain" in kwargs["system"].lower()  # cacheable system prompt
    msgs = kwargs["messages"]
    assert len(msgs) == 1 and msgs[0].role == "user"
    user_text = msgs[0].content[0].text
    assert "F-001" in user_text and "email enum" in user_text
    assert "F-002" in user_text and "IDOR on /reset" in user_text
    # no tools — probe is JSON-only
    assert kwargs["tools"] == []


# --- probe_chains: parsing -------------------------------------------------


def _valid_chain_json(new_id: str = "F-002", other_id: str = "F-001") -> str:
    return f"""{{
  "chains": [
    {{
      "name": "Email enum + IDOR -> mass takeover",
      "severity": 8.5,
      "parent_finding_ids": ["{other_id}", "{new_id}"],
      "reasoning": "Combine enumerated emails with IDOR reset to compromise N accounts.",
      "exploit_steps": [
        {{"step": 1, "description": "harvest emails", "tool": "http"}},
        {{"step": 2, "description": "reset via IDOR", "tool": "http"}}
      ]
    }}
  ]
}}"""


def test_probe_parses_valid_json_into_one_hypothesis() -> None:
    out = probe_chains(
        [_make_finding(1)],
        _make_finding(2),
        llm=_llm_returning(_valid_chain_json()),
        model="small",
    )
    assert len(out) == 1
    h = out[0]
    assert h.name.startswith("Email enum")
    assert h.severity == 8.5
    assert set(h.parent_finding_ids) == {"F-001", "F-002"}
    assert len(h.exploit_steps) == 2
    assert h.exploit_steps[0].tool == "http"


def test_probe_tolerates_markdown_fenced_json() -> None:
    fenced = f"```json\n{_valid_chain_json()}\n```"
    out = probe_chains(
        [_make_finding(1)],
        _make_finding(2),
        llm=_llm_returning(fenced),
        model="small",
    )
    assert len(out) == 1


def test_probe_tolerates_prose_around_json() -> None:
    wrapped = f"Sure, here's the analysis:\n\n{_valid_chain_json()}\n\nThanks!"
    out = probe_chains(
        [_make_finding(1)],
        _make_finding(2),
        llm=_llm_returning(wrapped),
        model="small",
    )
    assert len(out) == 1


def test_probe_returns_empty_on_malformed_json() -> None:
    out = probe_chains(
        [_make_finding(1)],
        _make_finding(2),
        llm=_llm_returning("not even close to json"),
        model="small",
    )
    assert out == []


def test_probe_returns_empty_when_chains_key_missing() -> None:
    out = probe_chains(
        [_make_finding(1)],
        _make_finding(2),
        llm=_llm_returning('{"hypotheses": []}'),
        model="small",
    )
    assert out == []


def test_probe_invokes_on_usage_callback_with_response_usage() -> None:
    """Caller (AgentLoop) needs the Usage to charge probe cost to its guard."""
    captured: list[Usage] = []
    probe_chains(
        [_make_finding(1)],
        _make_finding(2),
        llm=_llm_returning('{"chains": []}'),
        model="small",
        on_usage=captured.append,
    )
    assert len(captured) == 1
    assert isinstance(captured[0], Usage)


def test_probe_does_not_invoke_on_usage_when_short_circuits_on_no_prior() -> None:
    captured: list[Usage] = []
    probe_chains(
        [],
        _make_finding(1),
        llm=MagicMock(),
        model="small",
        on_usage=captured.append,
    )
    assert captured == []


def test_probe_does_not_invoke_on_usage_when_llm_raises() -> None:
    captured: list[Usage] = []
    probe_chains(
        [_make_finding(1)],
        _make_finding(2),
        llm=_llm_raising(RuntimeError("boom")),
        model="small",
        on_usage=captured.append,
    )
    assert captured == []


def test_probe_returns_empty_on_llm_failure() -> None:
    out = probe_chains(
        [_make_finding(1)],
        _make_finding(2),
        llm=_llm_raising(RuntimeError("network down")),
        model="small",
    )
    assert out == []


# --- probe_chains: filters -----------------------------------------------


def test_probe_drops_chain_with_unknown_parent_id() -> None:
    bad = """{"chains":[{"name":"x","severity":7.0,
        "parent_finding_ids":["F-001","F-999"],
        "reasoning":"r","exploit_steps":[]}]}"""
    out = probe_chains(
        [_make_finding(1)],
        _make_finding(2),
        llm=_llm_returning(bad),
        model="small",
    )
    # F-999 hallucinated → drop
    assert out == []


def test_probe_drops_chain_with_single_parent() -> None:
    single = """{"chains":[{"name":"x","severity":7.0,
        "parent_finding_ids":["F-002"],
        "reasoning":"r","exploit_steps":[]}]}"""
    out = probe_chains(
        [_make_finding(1)],
        _make_finding(2),
        llm=_llm_returning(single),
        model="small",
    )
    assert out == []


def test_probe_drops_chain_that_does_not_include_new_finding() -> None:
    no_new = """{"chains":[{"name":"x","severity":7.0,
        "parent_finding_ids":["F-001","F-003"],
        "reasoning":"r","exploit_steps":[]}]}"""
    out = probe_chains(
        [_make_finding(1), _make_finding(3)],
        _make_finding(2),
        llm=_llm_returning(no_new),
        model="small",
    )
    assert out == []


def test_probe_drops_chain_already_documented_in_existing_finding() -> None:
    # F-005 already documents a chain whose parent set is {F-001, F-002, F-005}
    documented = _make_finding(
        5,
        chain=[
            ExploitStep(step=1, description="from F-001", tool="http", evidence_ref="F-001"),
            ExploitStep(step=2, description="from F-002", tool="http", evidence_ref="F-002"),
        ],
    )
    new = _make_finding(2)
    # LLM proposes the SAME parent set
    duplicate = """{"chains":[{"name":"already-known","severity":7.0,
        "parent_finding_ids":["F-001","F-002","F-005"],
        "reasoning":"r","exploit_steps":[]}]}"""
    out = probe_chains(
        [_make_finding(1), documented],
        new,
        llm=_llm_returning(duplicate),
        model="small",
    )
    assert out == []


def test_probe_returns_only_well_formed_chains_drops_garbage_entries() -> None:
    mixed = """{"chains":[
        {"name":"good","severity":7.0,
         "parent_finding_ids":["F-001","F-002"],
         "reasoning":"r","exploit_steps":[]},
        {"severity":"NaN-like","parent_finding_ids":["F-001"]},
        {"name":42,"severity":3,"parent_finding_ids":["F-001","F-002"],"reasoning":"r"}
    ]}"""
    out = probe_chains(
        [_make_finding(1)],
        _make_finding(2),
        llm=_llm_returning(mixed),
        model="small",
    )
    assert len(out) == 1
    assert out[0].name == "good"


# --- hypothesis_to_finding ----------------------------------------------


def test_hypothesis_to_finding_prefixes_title_with_chain_marker() -> None:
    h = ChainHypothesis(
        name="X+Y collapse",
        severity=8.0,
        parent_finding_ids=["F-001", "F-002"],
        reasoning="combine for full takeover",
    )
    f, _body = hypothesis_to_finding(h, finding_id="F-009", host="10.0.0.1", port=443)
    assert f.title.startswith(CHAIN_TITLE_PREFIX)
    assert "X+Y collapse" in f.title


def test_hypothesis_to_finding_uses_provided_id_host_port() -> None:
    h = ChainHypothesis(
        name="n", severity=5.0, parent_finding_ids=["F-001", "F-002"], reasoning="r"
    )
    f, _ = hypothesis_to_finding(h, finding_id="F-042", host="1.1.1.1", port=8080)
    assert f.id == "F-042" and f.host == "1.1.1.1" and f.port == 8080


def test_hypothesis_to_finding_status_is_candidate_and_severity_clamped() -> None:
    # over-range severity must clamp to [0,10] so Finding schema validates
    h = ChainHypothesis(
        name="n", severity=99.0, parent_finding_ids=["F-001", "F-002"], reasoning="r"
    )
    f, _ = hypothesis_to_finding(h, finding_id="F-009", host="h", port=80)
    assert f.status == "candidate"
    assert f.cvss == 10.0

    h2 = ChainHypothesis(
        name="n", severity=-3.0, parent_finding_ids=["F-001", "F-002"], reasoning="r"
    )
    f2, _ = hypothesis_to_finding(h2, finding_id="F-009", host="h", port=80)
    assert f2.cvss == 0.0


def test_hypothesis_to_finding_embeds_reasoning_as_observation_evidence() -> None:
    h = ChainHypothesis(
        name="n", severity=5.0,
        parent_finding_ids=["F-001", "F-002"],
        reasoning="because of foo + bar",
    )
    f, _ = hypothesis_to_finding(h, finding_id="F-009", host="h", port=80)
    assert len(f.evidence) == 1
    ev = f.evidence[0]
    assert isinstance(ev, ObservationEvidence)
    assert "because of foo + bar" in ev.text
    assert "F-001" in ev.text and "F-002" in ev.text


def test_hypothesis_to_finding_carries_exploit_steps_into_chain() -> None:
    h = ChainHypothesis(
        name="n", severity=5.0,
        parent_finding_ids=["F-001", "F-002"], reasoning="r",
        exploit_steps=[
            ExploitStep(step=1, description="probe", tool="http"),
            ExploitStep(step=2, description="exploit", tool="sqlmap_run"),
        ],
    )
    f, _ = hypothesis_to_finding(h, finding_id="F-009", host="h", port=80)
    assert f.exploitation_chain is not None
    assert len(f.exploitation_chain) == 2
    assert f.exploitation_chain[1].tool == "sqlmap_run"


def test_hypothesis_to_finding_chain_is_none_when_no_steps() -> None:
    h = ChainHypothesis(
        name="n", severity=5.0, parent_finding_ids=["F-001", "F-002"], reasoning="r"
    )
    f, _ = hypothesis_to_finding(h, finding_id="F-009", host="h", port=80)
    # empty list becomes None so reports render the same as agent findings
    # that simply omitted the chain
    assert f.exploitation_chain is None


def test_hypothesis_to_finding_body_lists_parent_ids() -> None:
    h = ChainHypothesis(
        name="n", severity=5.0,
        parent_finding_ids=["F-001", "F-007", "F-012"],
        reasoning="r",
    )
    _, body = hypothesis_to_finding(h, finding_id="F-009", host="h", port=80)
    assert "F-001" in body and "F-007" in body and "F-012" in body
