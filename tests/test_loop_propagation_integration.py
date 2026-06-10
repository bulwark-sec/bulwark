"""Integration tests for the propagation hook in AgentLoop.

Pure rule logic is covered in test_propagation.py; these tests focus on
the loop wiring:
  - propagation fires on each newly-written finding,
  - it surfaces as `propagation.suggested` events + audit entries,
  - it runs INDEPENDENTLY of the LLM chain reasoner (no prior needed,
    no token cost, no budget gate),
  - it never re-fires on the same finding across consecutive ticks,
  - it can be disabled via `propagation_enabled=False`.
"""
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.loop import AgentLoop
from hellhound.audit import AuditLog
from hellhound.config import Scope
from hellhound.guards import CostGuard, ScopeGuard
from hellhound.llm import LLMClient
from hellhound.vault import Vault
from hellhound.vault.schema import (
    Finding,
    HttpRequestEvidence,
    serialize_note,
)


def _seed_finding(
    vault_dir: Path,
    n: int,
    *,
    title: str = "seed",
    cwe: str | None = "CWE-89",  # SQLi by default — won't trigger any propagation rule
    status: str = "candidate",
    host: str = "10.10.10.10",
    port: int = 80,
) -> Finding:
    """Write a real Finding markdown note to disk and return the model."""
    f = Finding(
        id=f"F-{n:03d}",
        title=title,
        host=host,
        port=port,
        cvss=7.5,
        status=status,  # type: ignore[arg-type]
        cwe=cwe,
        evidence=[
            HttpRequestEvidence(method="GET", url="/x", status=200, excerpt="ok"),
        ],
    )
    (vault_dir / "findings").mkdir(exist_ok=True)
    (vault_dir / "findings" / f"{f.id}.md").write_text(serialize_note(f, "body"))
    return f


def _make_loop(
    tmp_vault: Path,
    tmp_path: Path,
    *,
    propagation_enabled: bool = True,
    chain_reasoner_enabled: bool = False,  # isolate propagation in these tests
    budget_usd: float = 10.0,
) -> AgentLoop:
    return AgentLoop(
        llm=MagicMock(spec=LLMClient),
        model="claude-sonnet-4-6",
        vault=Vault(tmp_vault),
        sandbox=MagicMock(),
        scope_guard=ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[])),
        cost_guard=CostGuard(budget_usd=budget_usd, model="claude-sonnet-4-6"),
        audit=AuditLog(tmp_path / "audit.jsonl"),
        system_prompt="you are hellhound",
        max_steps=5,
        chain_reasoner_enabled=chain_reasoner_enabled,
        propagation_enabled=propagation_enabled,
    )


# --- Trigger conditions --------------------------------------------------


def test_propagation_fires_for_confirmed_xss_finding(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """A newly-written confirmed XSS finding should emit one
    `propagation.suggested` event (the xss_to_session_theft rule)."""
    events: list[dict[str, Any]] = []
    loop = _make_loop(tmp_vault, tmp_path)
    loop.on_event = events.append
    loop._known_finding_ids = set()

    _seed_finding(tmp_vault, 1, cwe="CWE-79", status="confirmed", title="XSS in /search")

    loop._probe_chains_for_new_findings()

    prop_events = [e for e in events if e.get("type") == "propagation.suggested"]
    assert len(prop_events) == 1
    assert prop_events[0]["rule"] == "xss_to_session_theft"
    assert prop_events[0]["trigger_finding_id"] == "F-001"
    assert "cascade_hint" in prop_events[0]


def test_propagation_does_not_fire_for_unrelated_cwe(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """A new SQLi finding (no propagation rule for CWE-89 yet) should
    not produce a propagation event — silent absence is the contract."""
    events: list[dict[str, Any]] = []
    loop = _make_loop(tmp_vault, tmp_path)
    loop.on_event = events.append
    loop._known_finding_ids = set()

    _seed_finding(tmp_vault, 1, cwe="CWE-89", status="confirmed")

    loop._probe_chains_for_new_findings()

    assert not any(e.get("type") == "propagation.suggested" for e in events)


def test_propagation_does_not_fire_for_candidate_status(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """status='candidate' is a weaker claim — propagation rules only fire
    on confirmed findings to avoid burning budget on speculative leads."""
    events: list[dict[str, Any]] = []
    loop = _make_loop(tmp_vault, tmp_path)
    loop.on_event = events.append
    loop._known_finding_ids = set()

    _seed_finding(tmp_vault, 1, cwe="CWE-79", status="candidate")

    loop._probe_chains_for_new_findings()

    assert not any(e.get("type") == "propagation.suggested" for e in events)


# --- Independence from the LLM chain reasoner --------------------------


def test_propagation_fires_even_without_prior_findings(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """The LLM chain reasoner needs ≥1 prior real finding to do useful
    work; propagation has no such requirement — a brand-new finding
    with no prior context still triggers its rules."""
    events: list[dict[str, Any]] = []
    loop = _make_loop(tmp_vault, tmp_path)
    loop.on_event = events.append
    loop._known_finding_ids = set()

    # ONE finding only — no priors.
    _seed_finding(tmp_vault, 1, cwe="CWE-918", status="confirmed", title="SSRF /api")

    loop._probe_chains_for_new_findings()

    prop_events = [e for e in events if e.get("type") == "propagation.suggested"]
    assert len(prop_events) == 1
    assert prop_events[0]["rule"] == "ssrf_to_imds"


def test_propagation_does_not_consume_budget(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """Propagation is pure pattern matching, zero LLM calls — even a
    tiny budget that would block the LLM chain reasoner cannot block it."""
    events: list[dict[str, Any]] = []
    loop = _make_loop(tmp_vault, tmp_path, budget_usd=0.0001)
    loop.on_event = events.append
    loop._known_finding_ids = set()
    spent_before = loop.cost_guard.spent_usd

    _seed_finding(tmp_vault, 1, cwe="CWE-79", status="confirmed")

    loop._probe_chains_for_new_findings()

    assert loop.cost_guard.spent_usd == spent_before
    assert any(e.get("type") == "propagation.suggested" for e in events)


# --- Disable switch ------------------------------------------------------


def test_propagation_skipped_when_disabled(tmp_vault: Path, tmp_path: Path) -> None:
    events: list[dict[str, Any]] = []
    loop = _make_loop(tmp_vault, tmp_path, propagation_enabled=False)
    loop.on_event = events.append
    loop._known_finding_ids = set()

    _seed_finding(tmp_vault, 1, cwe="CWE-79", status="confirmed")

    loop._probe_chains_for_new_findings()

    assert not any(e.get("type") == "propagation.suggested" for e in events)


# --- Bookkeeping ---------------------------------------------------------


def test_propagation_writes_audit_entry_per_suggestion(
    tmp_vault: Path, tmp_path: Path
) -> None:
    loop = _make_loop(tmp_vault, tmp_path)
    loop._known_finding_ids = set()

    _seed_finding(tmp_vault, 1, cwe="CWE-22", status="confirmed", title="LFI /download")

    loop._probe_chains_for_new_findings()

    log_lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    prop_entries = [line for line in log_lines if "propagation.suggested" in line]
    # A confirmed CWE-22 LFI now yields TWO complementary suggestions — the
    # secrets-hunt AND the EXPLOIT-3 weaponize-with-playbook routing (title
    # "LFI ..." maps to lfi_exploit) — one audit entry per suggestion.
    assert len(prop_entries) == 2
    blob = "\n".join(prop_entries)
    assert "file_read_secrets_hunt" in blob
    assert "weaponize_with_playbook" in blob
    assert all("F-001" in e for e in prop_entries)


def test_propagation_does_not_re_fire_on_subsequent_ticks(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """Once a finding has been seen, the next call to the hook must NOT
    re-emit suggestions for it — `_known_finding_ids` is the shared
    bookkeeping that protects against re-fire."""
    events: list[dict[str, Any]] = []
    loop = _make_loop(tmp_vault, tmp_path)
    loop.on_event = events.append
    loop._known_finding_ids = set()

    _seed_finding(tmp_vault, 1, cwe="CWE-79", status="confirmed")

    loop._probe_chains_for_new_findings()
    first_pass = [e for e in events if e.get("type") == "propagation.suggested"]
    assert len(first_pass) == 1

    # No new finding → second pass must be silent.
    loop._probe_chains_for_new_findings()
    second_pass = [e for e in events if e.get("type") == "propagation.suggested"]
    assert len(second_pass) == 1  # unchanged


def test_propagation_fires_once_per_new_finding_in_same_pass(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """Two new findings of different rule families written between
    consecutive ticks each get their own propagation event."""
    events: list[dict[str, Any]] = []
    loop = _make_loop(tmp_vault, tmp_path)
    loop.on_event = events.append
    loop._known_finding_ids = set()

    _seed_finding(tmp_vault, 1, cwe="CWE-79", status="confirmed", title="XSS")
    _seed_finding(tmp_vault, 2, cwe="CWE-918", status="confirmed", title="SSRF")

    loop._probe_chains_for_new_findings()

    prop_events = [e for e in events if e.get("type") == "propagation.suggested"]
    rules = {e["rule"] for e in prop_events}
    assert rules == {"xss_to_session_theft", "ssrf_to_imds"}
