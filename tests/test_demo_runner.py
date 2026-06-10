"""Tests for the demo-mode replay runner."""
from pathlib import Path
from typing import Any

from hellhound.vault import Vault
from hellhound.vault.schema import Credential, Finding, Host
from hellhound.web.api.demo_runner import (
    DEMO_SCRIPT,
    DemoScriptStep,
    run_demo_script,
    seed_demo_vault,
)

# --- seed_demo_vault ----------------------------------------------------


def test_seed_demo_vault_creates_expected_subdirs(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    seed_demo_vault(vault_dir)
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        assert (vault_dir / sub).exists(), f"missing subdir: {sub}"


def test_seed_demo_vault_writes_at_least_three_findings(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    seed_demo_vault(vault_dir)
    vault = Vault(vault_dir)
    findings = vault.list_notes("findings")
    assert len(findings) >= 3, f"expected ≥3 findings, got {findings}"


def test_seed_demo_vault_has_one_critical_finding(tmp_path: Path) -> None:
    """The demo must include a CRITICAL finding so /vault shows the
    SeverityBadge in red — the point is to look polished."""
    vault_dir = tmp_path / "vault"
    seed_demo_vault(vault_dir)
    vault = Vault(vault_dir)
    critical = []
    for rel in vault.list_notes("findings"):
        meta, _ = vault.read_note(rel, Finding)
        if meta.cvss >= 9.0:
            critical.append(meta)
    assert critical, "demo vault must include at least one CRITICAL finding"


def test_seed_demo_vault_has_one_chain_finding(tmp_path: Path) -> None:
    """A [CHAIN] finding to show off the chain reasoner UI surface."""
    vault_dir = tmp_path / "vault"
    seed_demo_vault(vault_dir)
    vault = Vault(vault_dir)
    chains = []
    for rel in vault.list_notes("findings"):
        meta, _ = vault.read_note(rel, Finding)
        if meta.title.startswith("[CHAIN]"):
            chains.append(meta)
    assert chains, "demo vault must include a [CHAIN] finding"


def test_seed_demo_vault_writes_host_and_credential(tmp_path: Path) -> None:
    """Every kind of vault note shown in /vault — hosts + creds — must
    have at least one entry so the per-kind Pill counts are non-zero."""
    vault_dir = tmp_path / "vault"
    seed_demo_vault(vault_dir)
    vault = Vault(vault_dir)
    hosts = vault.list_notes("hosts")
    creds = vault.list_notes("creds")
    assert hosts and creds
    # validate they parse
    for rel in hosts:
        vault.read_note(rel, Host)
    for rel in creds:
        vault.read_note(rel, Credential)


def test_seed_is_idempotent(tmp_path: Path) -> None:
    """Re-seeding the same directory must not raise and must not duplicate."""
    vault_dir = tmp_path / "vault"
    seed_demo_vault(vault_dir)
    n_first = len(Vault(vault_dir).list_notes("findings"))
    seed_demo_vault(vault_dir)
    n_second = len(Vault(vault_dir).list_notes("findings"))
    assert n_first == n_second


# --- DEMO_SCRIPT --------------------------------------------------------


def test_demo_script_has_realistic_event_mix() -> None:
    """The script must hit enough event types to exercise every panel of
    the /run page (step, tool, budget, chain, finding-ish writes, race)."""
    types = {step.event["type"] for step in DEMO_SCRIPT if "type" in step.event}
    assert "engagement.starting" in types
    assert "engagement.ready" in types
    assert "step.start" in types
    assert "tool.call" in types
    assert "tool.result" in types
    assert "budget.spent" in types
    assert "chain.hypothesis" in types
    assert "race.phase" in types
    assert "engagement.done" in types


def test_demo_script_total_duration_is_short() -> None:
    """Whole replay must fit a demo attention span — under 60s."""
    total = sum(s.delay_s for s in DEMO_SCRIPT)
    assert total < 60, f"demo too long ({total}s)"


def test_demo_script_first_event_is_engagement_starting() -> None:
    assert DEMO_SCRIPT[0].event.get("type") == "engagement.starting"


def test_demo_script_last_event_is_engagement_done() -> None:
    assert DEMO_SCRIPT[-1].event.get("type") == "engagement.done"


# --- run_demo_script ----------------------------------------------------


def test_run_demo_script_publishes_every_event_in_order() -> None:
    """The runner must call the publisher with each scripted event,
    in order, with engagement_id injected."""
    received: list[dict[str, Any]] = []

    def fake_pub(event: dict[str, Any]) -> None:
        received.append(event)

    # Compress all delays to 0 so the test runs instantly.
    fast_script = [DemoScriptStep(delay_s=0.0, event=s.event) for s in DEMO_SCRIPT]
    run_demo_script(fast_script, publisher=fake_pub, engagement_id="demo-x")

    assert len(received) == len(DEMO_SCRIPT)
    assert received[0]["type"] == "engagement.starting"
    assert received[-1]["type"] == "engagement.done"
    # engagement-keyed events carry the id
    for e in received:
        if e["type"].startswith("engagement."):
            assert e.get("id") == "demo-x"


def test_run_demo_script_survives_publisher_exception() -> None:
    """One bad publisher call must not abort the rest of the script —
    real subscribers can drop / disconnect at any time."""
    received: list[dict[str, Any]] = []
    count = [0]

    def flaky_pub(event: dict[str, Any]) -> None:
        count[0] += 1
        if count[0] == 3:
            raise RuntimeError("subscriber gone")
        received.append(event)

    fast_script = [DemoScriptStep(delay_s=0.0, event=s.event) for s in DEMO_SCRIPT]
    run_demo_script(fast_script, publisher=flaky_pub, engagement_id="demo-y")
    # most events still made it through (we dropped exactly one)
    assert len(received) == len(DEMO_SCRIPT) - 1
