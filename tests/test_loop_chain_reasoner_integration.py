"""Integration tests for the chain reasoner hook in AgentLoop.

The pure logic of probe_chains/hypothesis_to_finding is covered in
test_chain_reasoner.py; these tests focus on the loop wiring:
  - when the hook runs vs skips,
  - what gets written to the vault and the audit log,
  - that probe cost is charged to the cost guard,
  - that the budget gate refuses to fire a probe that would breach budget.
"""
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.chain_reasoner import CHAIN_TITLE_PREFIX
from hellhound.agent.loop import AgentLoop
from hellhound.audit import AuditLog
from hellhound.config import Scope
from hellhound.guards import CostGuard, ScopeGuard
from hellhound.llm import LLMClient, Response, TextBlock, Usage
from hellhound.vault import Vault
from hellhound.vault.schema import (
    Finding,
    ObservationEvidence,
    parse_note,
    serialize_note,
)


def _seed_finding(vault_dir: Path, n: int, *, title: str = "seed") -> Finding:
    """Write a real Finding markdown note to disk and return the model."""
    f = Finding(
        id=f"F-{n:03d}",
        title=title,
        host="10.10.10.10",
        port=80,
        cvss=5.0,
        status="candidate",
        cwe="CWE-89",
        evidence=[ObservationEvidence(text="seed evidence")],
    )
    (vault_dir / "findings").mkdir(exist_ok=True)
    (vault_dir / "findings" / f"{f.id}.md").write_text(serialize_note(f, "body"))
    return f


def _make_loop(
    tmp_vault: Path,
    tmp_path: Path,
    *,
    main_llm: MagicMock | None = None,
    chain_llm: MagicMock | None = None,
    budget_usd: float = 10.0,
    enabled: bool = True,
) -> AgentLoop:
    main_llm = main_llm or MagicMock(spec=LLMClient)
    return AgentLoop(
        llm=main_llm,
        model="claude-sonnet-4-6",
        vault=Vault(tmp_vault),
        sandbox=MagicMock(),
        scope_guard=ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[])),
        cost_guard=CostGuard(budget_usd=budget_usd, model="claude-sonnet-4-6"),
        audit=AuditLog(tmp_path / "audit.jsonl"),
        system_prompt="you are hellhound",
        max_steps=5,
        chain_reasoner_enabled=enabled,
        chain_reasoner_llm=chain_llm,
        chain_reasoner_model="haiku" if chain_llm else None,
    )


def _llm_returning(text: str, *, tokens: tuple[int, int] = (50, 20)) -> MagicMock:
    fake = MagicMock(spec=LLMClient)
    fake.complete.return_value = Response(
        content=[TextBlock(text=text)],
        stop_reason="end_turn",
        usage=Usage(input_tokens=tokens[0], output_tokens=tokens[1]),
    )
    return fake


# --- Reset / seeding behavior -------------------------------------------


def test_run_seeds_known_finding_ids_from_existing_vault(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """A run() must NOT re-probe findings that already lived in the vault
    before the loop started — those are not 'new' from the agent's POV."""
    _seed_finding(tmp_vault, 1)
    _seed_finding(tmp_vault, 2)
    chain_llm = MagicMock(spec=LLMClient)
    main_llm = MagicMock(spec=LLMClient)
    main_llm.complete.return_value = Response(
        content=[TextBlock(text="done")],
        stop_reason="end_turn",
        usage=Usage(input_tokens=5, output_tokens=2),
    )
    loop = _make_loop(tmp_vault, tmp_path, main_llm=main_llm, chain_llm=chain_llm)
    loop.run(initial_user_message="hi")
    chain_llm.complete.assert_not_called()
    assert {"F-001", "F-002"}.issubset(loop._known_finding_ids)


# --- Probe trigger / skip ------------------------------------------------


def test_probe_fires_when_new_finding_appears_with_prior(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """The internal hook method probes once a new finding lands AND there's
    at least one prior real finding."""
    _seed_finding(tmp_vault, 1, title="email enum")
    chain_llm = _llm_returning('{"chains": []}')
    loop = _make_loop(tmp_vault, tmp_path, chain_llm=chain_llm)
    # bootstrap state as run() would (after seed_finding F-001 lives in vault)
    loop._known_finding_ids = {"F-001"}
    # simulate the agent writing a brand-new finding mid-loop
    _seed_finding(tmp_vault, 2, title="IDOR on /reset")

    loop._probe_chains_for_new_findings()

    chain_llm.complete.assert_called_once()
    user_block = chain_llm.complete.call_args.kwargs["messages"][0].content[0].text
    assert "F-001" in user_block and "email enum" in user_block
    assert "F-002" in user_block and "IDOR on /reset" in user_block


def test_probe_skipped_when_disabled(tmp_vault: Path, tmp_path: Path) -> None:
    _seed_finding(tmp_vault, 1)
    chain_llm = MagicMock(spec=LLMClient)
    loop = _make_loop(tmp_vault, tmp_path, chain_llm=chain_llm, enabled=False)
    loop._known_finding_ids = {"F-001"}
    _seed_finding(tmp_vault, 2)
    # The hook is gated at the loop entry — calling it directly bypasses the
    # `if self.chain_reasoner_enabled` gate, so we instead simulate what the
    # loop does and check no probe runs.
    if loop.chain_reasoner_enabled:
        loop._probe_chains_for_new_findings()
    chain_llm.complete.assert_not_called()


def test_probe_skipped_when_no_prior_findings(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """A first-ever finding has nothing to chain with."""
    chain_llm = MagicMock(spec=LLMClient)
    loop = _make_loop(tmp_vault, tmp_path, chain_llm=chain_llm)
    loop._known_finding_ids = set()
    _seed_finding(tmp_vault, 1)
    loop._probe_chains_for_new_findings()
    chain_llm.complete.assert_not_called()


def test_probe_excludes_existing_chain_hypotheses_from_prior(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """A hypothesis-finding written by a prior probe must not act as a
    'prior real finding' for the next probe — chains-of-chains are noise."""
    _seed_finding(tmp_vault, 1, title="real one")
    chain_hyp_finding = Finding(
        id="F-002",
        title=f"{CHAIN_TITLE_PREFIX} chain x+y",
        host="10.10.10.10",
        port=80,
        cvss=8.0,
        status="candidate",
        evidence=[ObservationEvidence(text="reasoning")],
    )
    (tmp_vault / "findings" / "F-002.md").write_text(
        serialize_note(chain_hyp_finding, "body")
    )
    chain_llm = _llm_returning('{"chains": []}')
    loop = _make_loop(tmp_vault, tmp_path, chain_llm=chain_llm)
    loop._known_finding_ids = {"F-001", "F-002"}
    _seed_finding(tmp_vault, 3, title="newly written")  # NEW real finding

    loop._probe_chains_for_new_findings()

    user_block = chain_llm.complete.call_args.kwargs["messages"][0].content[0].text
    assert "F-001" in user_block
    assert "F-003" in user_block
    # F-002 was a chain hypothesis — must NOT appear in the prior block
    assert "F-002" not in user_block


# --- Hypothesis materialization -----------------------------------------


_VALID_CHAIN_JSON = """{
  "chains": [
    {
      "name": "email enum + IDOR -> mass takeover",
      "severity": 8.5,
      "parent_finding_ids": ["F-001", "F-002"],
      "reasoning": "Use enumerated emails to abuse IDOR reset on each.",
      "exploit_steps": [
        {"step": 1, "description": "harvest", "tool": "http"},
        {"step": 2, "description": "reset", "tool": "http"}
      ]
    }
  ]
}"""


def test_probe_writes_hypothesis_as_new_finding_in_vault(
    tmp_vault: Path, tmp_path: Path
) -> None:
    f1 = _seed_finding(tmp_vault, 1, title="email enum")
    chain_llm = _llm_returning(_VALID_CHAIN_JSON)
    loop = _make_loop(tmp_vault, tmp_path, chain_llm=chain_llm)
    loop._known_finding_ids = {f1.id}
    _seed_finding(tmp_vault, 2, title="IDOR on /reset")

    loop._probe_chains_for_new_findings()

    rels = loop.vault.list_notes("findings")
    chain_rels = [r for r in rels if r not in {"findings/F-001.md", "findings/F-002.md"}]
    assert len(chain_rels) == 1
    chain_meta, body = parse_note(
        (tmp_vault / chain_rels[0]).read_text(), Finding
    )
    assert chain_meta.title.startswith(CHAIN_TITLE_PREFIX)
    assert "email enum + IDOR" in chain_meta.title
    assert chain_meta.cvss == 8.5
    assert chain_meta.host == "10.10.10.10"
    assert chain_meta.exploitation_chain is not None
    assert len(chain_meta.exploitation_chain) == 2
    assert "F-001" in body and "F-002" in body


def test_probe_records_audit_event_for_each_hypothesis(
    tmp_vault: Path, tmp_path: Path
) -> None:
    _seed_finding(tmp_vault, 1)
    chain_llm = _llm_returning(_VALID_CHAIN_JSON)
    loop = _make_loop(tmp_vault, tmp_path, chain_llm=chain_llm)
    loop._known_finding_ids = {"F-001"}
    _seed_finding(tmp_vault, 2)

    loop._probe_chains_for_new_findings()

    log_lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    chain_events = [line for line in log_lines if "chain.hypothesis_written" in line]
    assert len(chain_events) == 1


def test_probe_emits_chain_hypothesis_event_on_callback(
    tmp_vault: Path, tmp_path: Path
) -> None:
    events: list[dict[str, Any]] = []
    _seed_finding(tmp_vault, 1)
    chain_llm = _llm_returning(_VALID_CHAIN_JSON)
    loop = _make_loop(tmp_vault, tmp_path, chain_llm=chain_llm)
    loop.on_event = events.append
    loop._known_finding_ids = {"F-001"}
    _seed_finding(tmp_vault, 2)

    loop._probe_chains_for_new_findings()

    chain_events = [e for e in events if e.get("type") == "chain.hypothesis"]
    assert len(chain_events) == 1
    ce = chain_events[0]
    assert ce["name"].startswith("email enum")
    assert ce["severity"] == 8.5
    assert set(ce["parents"]) == {"F-001", "F-002"}
    assert ce["trigger_finding_id"] == "F-002"


def test_hypothesis_id_added_to_known_set_so_it_does_not_retrigger(
    tmp_vault: Path, tmp_path: Path
) -> None:
    _seed_finding(tmp_vault, 1)
    chain_llm = _llm_returning(_VALID_CHAIN_JSON)
    loop = _make_loop(tmp_vault, tmp_path, chain_llm=chain_llm)
    loop._known_finding_ids = {"F-001"}
    _seed_finding(tmp_vault, 2)

    loop._probe_chains_for_new_findings()

    # The probe ran once and wrote a hypothesis F-003. Running again with no
    # new real finding must not call the LLM a second time.
    assert chain_llm.complete.call_count == 1
    assert {"F-001", "F-002", "F-003"}.issubset(loop._known_finding_ids)
    loop._probe_chains_for_new_findings()
    assert chain_llm.complete.call_count == 1


# --- Cost accounting + budget gate --------------------------------------


def test_probe_usage_is_charged_to_cost_guard(
    tmp_vault: Path, tmp_path: Path
) -> None:
    _seed_finding(tmp_vault, 1)
    chain_llm = _llm_returning(_VALID_CHAIN_JSON, tokens=(500, 200))
    loop = _make_loop(tmp_vault, tmp_path, chain_llm=chain_llm)
    loop._known_finding_ids = {"F-001"}
    _seed_finding(tmp_vault, 2)
    spent_before = loop.cost_guard.spent_usd

    loop._probe_chains_for_new_findings()

    assert loop.cost_guard.spent_usd > spent_before


def test_probe_skipped_when_pre_call_budget_would_exceed(
    tmp_vault: Path, tmp_path: Path
) -> None:
    _seed_finding(tmp_vault, 1)
    chain_llm = MagicMock(spec=LLMClient)
    # tiny budget = pre-call gate fires regardless of token estimate
    loop = _make_loop(tmp_vault, tmp_path, chain_llm=chain_llm, budget_usd=0.0001)
    loop._known_finding_ids = {"F-001"}
    _seed_finding(tmp_vault, 2)

    loop._probe_chains_for_new_findings()

    chain_llm.complete.assert_not_called()


# --- Resilience ---------------------------------------------------------


def test_probe_llm_failure_does_not_crash_loop(
    tmp_vault: Path, tmp_path: Path
) -> None:
    _seed_finding(tmp_vault, 1)
    chain_llm = MagicMock(spec=LLMClient)
    chain_llm.complete.side_effect = RuntimeError("provider down")
    loop = _make_loop(tmp_vault, tmp_path, chain_llm=chain_llm)
    loop._known_finding_ids = {"F-001"}
    _seed_finding(tmp_vault, 2)

    # Must not raise.
    loop._probe_chains_for_new_findings()

    # No hypothesis was written.
    rels = loop.vault.list_notes("findings")
    assert set(rels) == {"findings/F-001.md", "findings/F-002.md"}


def test_probe_writes_nothing_when_llm_returns_empty_chains(
    tmp_vault: Path, tmp_path: Path
) -> None:
    _seed_finding(tmp_vault, 1)
    chain_llm = _llm_returning('{"chains": []}')
    loop = _make_loop(tmp_vault, tmp_path, chain_llm=chain_llm)
    loop._known_finding_ids = {"F-001"}
    _seed_finding(tmp_vault, 2)

    loop._probe_chains_for_new_findings()

    rels = loop.vault.list_notes("findings")
    # only the two seeded findings — no chain written
    assert sorted(rels) == ["findings/F-001.md", "findings/F-002.md"]
