"""Tests for the race-to-flag dispatch policy.

The policy is pure: given (elapsed time, vault state), return the current
phase + an optional reminder message to inject into the next LLM turn.
The agent loop owns the injection plumbing; this module owns the
state machine.
"""
from pathlib import Path

from hellhound.agent.race_policy import (
    PHASE_EXPLOIT,
    PHASE_PANIC,
    PHASE_PIVOT,
    PHASE_RECON,
    RacePolicy,
)
from hellhound.vault import Vault
from hellhound.vault.schema import (
    Credential,
    Finding,
    ObservationEvidence,
    serialize_note,
)

# --- Fixtures -----------------------------------------------------------


def _vault(tmp_path: Path) -> Vault:
    """An empty Vault rooted at tmp_path with the canonical subdirs."""
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        (tmp_path / sub).mkdir(parents=True, exist_ok=True)
    return Vault(tmp_path)


def _write_finding(vault: Vault, n: int, *, cvss: float, status: str = "candidate") -> None:
    f = Finding(
        id=f"F-{n:03d}",
        title=f"finding {n}",
        host="10.10.10.10",
        port=80,
        cvss=cvss,
        status=status,  # type: ignore[arg-type]
        evidence=[ObservationEvidence(text="seed")],
    )
    (vault.root / "findings" / f"{f.id}.md").write_text(serialize_note(f, "body"))


def _write_credential(vault: Vault, n: int) -> None:
    c = Credential(
        host="10.10.10.10",
        service="ssh",
        port=22,
        username=f"user{n}",
        password="hunter2",
        source="default-creds",
        verified=True,
    )
    (vault.root / "creds" / f"cred-{n}.md").write_text(serialize_note(c, "body"))


# --- Phase detection ----------------------------------------------------


def test_phase_starts_in_recon_with_no_findings_and_no_time_elapsed(
    tmp_path: Path,
) -> None:
    vault = _vault(tmp_path)
    policy = RacePolicy(total_seconds=600.0, start_monotonic=1000.0)
    assert policy.current_phase(vault, now=1000.0) == PHASE_RECON


def test_phase_transitions_to_pivot_after_40_pct_elapsed(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    policy = RacePolicy(total_seconds=100.0, start_monotonic=0.0)
    assert policy.current_phase(vault, now=39.0) == PHASE_RECON
    assert policy.current_phase(vault, now=40.0) == PHASE_PIVOT
    assert policy.current_phase(vault, now=80.0) == PHASE_PIVOT


def test_phase_jumps_to_pivot_when_high_finding_lands_early(tmp_path: Path) -> None:
    """A HIGH finding (CVSS ≥ 7) is enough to abandon recon, even at 5% elapsed."""
    vault = _vault(tmp_path)
    _write_finding(vault, 1, cvss=7.5)
    policy = RacePolicy(total_seconds=600.0, start_monotonic=0.0)
    assert policy.current_phase(vault, now=30.0) == PHASE_PIVOT


def test_phase_stays_recon_when_only_low_findings(tmp_path: Path) -> None:
    """An INFO/LOW finding doesn't trigger pivot — wait for HIGH+ or time."""
    vault = _vault(tmp_path)
    _write_finding(vault, 1, cvss=3.0)
    _write_finding(vault, 2, cvss=5.5)
    policy = RacePolicy(total_seconds=600.0, start_monotonic=0.0)
    assert policy.current_phase(vault, now=10.0) == PHASE_RECON


def test_phase_panic_at_90_pct_without_foothold(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    _write_finding(vault, 1, cvss=6.5)  # medium only — no foothold
    policy = RacePolicy(total_seconds=100.0, start_monotonic=0.0)
    assert policy.current_phase(vault, now=91.0) == PHASE_PANIC


def test_phase_exploit_when_credential_present_overrides_panic(tmp_path: Path) -> None:
    """Foothold beats panic — if you popped a cred, no point panicking."""
    vault = _vault(tmp_path)
    _write_credential(vault, 1)
    policy = RacePolicy(total_seconds=100.0, start_monotonic=0.0)
    assert policy.current_phase(vault, now=95.0) == PHASE_EXPLOIT


def test_phase_exploit_when_critical_confirmed_finding(tmp_path: Path) -> None:
    """A CRITICAL (CVSS ≥ 9) confirmed finding = foothold."""
    vault = _vault(tmp_path)
    _write_finding(vault, 1, cvss=9.8, status="confirmed")
    policy = RacePolicy(total_seconds=100.0, start_monotonic=0.0)
    assert policy.current_phase(vault, now=50.0) == PHASE_EXPLOIT


def test_phase_high_finding_but_only_candidate_status_stays_pivot(
    tmp_path: Path,
) -> None:
    """A 9.5 finding still in candidate status is a LEAD, not a foothold."""
    vault = _vault(tmp_path)
    _write_finding(vault, 1, cvss=9.5, status="candidate")
    policy = RacePolicy(total_seconds=100.0, start_monotonic=0.0)
    assert policy.current_phase(vault, now=50.0) == PHASE_PIVOT


# --- Reminder injection (one-shot per phase) ----------------------------


def test_next_reminder_returns_text_first_time_then_none_for_same_phase(
    tmp_path: Path,
) -> None:
    _vault(tmp_path)  # not used directly — keep fixture for parity
    policy = RacePolicy(total_seconds=100.0, start_monotonic=0.0)

    first = policy.next_reminder(PHASE_RECON, time_remaining=100.0)
    assert first is not None and "recon" in first.lower()
    assert "100" in first  # time budget surfaced

    # Same phase again → no re-injection
    assert policy.next_reminder(PHASE_RECON, time_remaining=80.0) is None


def test_next_reminder_fires_again_when_phase_changes(tmp_path: Path) -> None:
    policy = RacePolicy(total_seconds=100.0, start_monotonic=0.0)
    assert policy.next_reminder(PHASE_RECON, time_remaining=100.0) is not None
    assert policy.next_reminder(PHASE_PIVOT, time_remaining=60.0) is not None
    assert policy.next_reminder(PHASE_EXPLOIT, time_remaining=20.0) is not None


def test_reminder_text_mentions_remaining_seconds_per_phase(tmp_path: Path) -> None:
    """The reminder must include the time budget so the agent can pace itself."""
    policy = RacePolicy(total_seconds=100.0, start_monotonic=0.0)
    for phase, label in [
        (PHASE_RECON, "recon"), (PHASE_PIVOT, "pivot"),
        (PHASE_EXPLOIT, "exploit"), (PHASE_PANIC, "panic"),
    ]:
        # reset injection state for each independent check
        policy._injected_phases.clear()
        msg = policy.next_reminder(phase, time_remaining=42.0)
        assert msg is not None
        assert "42" in msg
        assert label in msg.lower()


# --- Time-remaining helper ---------------------------------------------


def test_time_remaining_clamps_to_zero_when_overrun(tmp_path: Path) -> None:
    policy = RacePolicy(total_seconds=10.0, start_monotonic=0.0)
    assert policy.time_remaining(now=15.0) == 0.0


def test_time_remaining_returns_full_budget_at_start(tmp_path: Path) -> None:
    policy = RacePolicy(total_seconds=600.0, start_monotonic=1000.0)
    assert policy.time_remaining(now=1000.0) == 600.0


# --- Robustness: corrupted vault must not crash policy -----------------


def test_phase_detection_ignores_unparseable_finding_notes(
    tmp_path: Path,
) -> None:
    """A garbage .md file in findings/ must not raise — policy keeps going."""
    vault = _vault(tmp_path)
    (vault.root / "findings" / "broken.md").write_text("not yaml at all")
    _write_finding(vault, 1, cvss=8.0)  # one valid HIGH
    policy = RacePolicy(total_seconds=600.0, start_monotonic=0.0)
    assert policy.current_phase(vault, now=10.0) == PHASE_PIVOT
