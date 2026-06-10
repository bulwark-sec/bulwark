"""Race-to-flag dispatch policy — time-bounded mode that biases the agent
toward breadth-first recon early, focused pivoting on the first HIGH+
lead, and panic heuristics when the clock is almost out.

Pure state machine: given the elapsed wall time and the current vault
state, return the phase + a one-shot reminder string to inject into the
next LLM turn. The AgentLoop owns the injection plumbing; this module
owns the policy.

Phases (one terminal, three transient):
- RECON   : 0-40 % elapsed, no HIGH+ finding yet
- PIVOT   : crossed 40 % elapsed OR a HIGH+ finding landed
- EXPLOIT : terminal -- foothold (confirmed credential or critical
            confirmed finding) is in the vault
- PANIC   : last 10 % of budget without a foothold

Phase precedence: EXPLOIT > PANIC > PIVOT > RECON. A foothold always
beats the clock; the clock beats recon.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from hellhound.vault import Vault
from hellhound.vault.schema import Credential, Finding, parse_note

PHASE_RECON = "recon"
PHASE_PIVOT = "pivot"
PHASE_EXPLOIT = "exploit"
PHASE_PANIC = "panic"

# Where the phase transitions sit on the elapsed / total ratio.
_PIVOT_AT = 0.40
_PANIC_AT = 0.90

# Severity thresholds for the foothold detector.
_HIGH_CVSS = 7.0
_CRITICAL_CVSS = 9.0


_REMINDER_TEMPLATES: dict[str, str] = {
    PHASE_RECON: (
        "[RACE-TO-FLAG · RECON · {seconds_left}s left] You are in the "
        "recon-blitz phase. Surface as many attack angles as possible, "
        "FAST: scan_low_hanging_files, js_recon_extract, port / subdomain "
        "/ dir enumeration on every host. Wide and shallow. Do NOT dive "
        "into any single bug yet."
    ),
    PHASE_PIVOT: (
        "[RACE-TO-FLAG · PIVOT · {seconds_left}s left] Stop further recon. "
        "Pick the single most promising finding and spend the rest of the "
        "budget validating + chaining it end-to-end. Drop secondary leads."
    ),
    PHASE_EXPLOIT: (
        "[RACE-TO-FLAG · EXPLOIT · {seconds_left}s left] Foothold confirmed. "
        "Drive to flag / DA / root from here: enumerate from the foothold "
        "(sudo -l, env secrets, AD group membership, S3 access, sibling "
        "creds in vault). Every step must answer 'does this get me closer "
        "to flag?'."
    ),
    PHASE_PANIC: (
        "[RACE-TO-FLAG · PANIC · {seconds_left}s left] Clock is almost out, "
        "no foothold. Abandon careful methodology: default creds on every "
        "login (hydra_brute), weak passwords on every exposed service, "
        "known CVEs on every banner. Best-shot heuristics only — anything "
        "with a chance to break in."
    ),
}


@dataclass
class RacePolicy:
    """Time-bounded dispatch policy state.

    ``total_seconds`` is the operator's hard wall-clock budget for the
    engagement. ``start_monotonic`` is captured at construction time so
    the policy survives a process re-attach (the agent loop owns when to
    instantiate / persist it).
    """

    total_seconds: float
    start_monotonic: float = field(default_factory=time.monotonic)
    _injected_phases: set[str] = field(default_factory=set, init=False)

    def time_remaining(self, *, now: float | None = None) -> float:
        """Return wall-clock seconds remaining; clamped to ≥0."""
        elapsed = (now if now is not None else time.monotonic()) - self.start_monotonic
        return max(0.0, self.total_seconds - elapsed)

    def current_phase(self, vault: Vault, *, now: float | None = None) -> str:
        """Compute the active phase from elapsed time + vault foothold state."""
        elapsed = (now if now is not None else time.monotonic()) - self.start_monotonic
        progress = elapsed / max(self.total_seconds, 1e-6)
        findings = self._read_findings(vault)
        has_foothold = self._has_foothold(vault, findings)
        has_high = any(f.cvss >= _HIGH_CVSS for f in findings)

        # EXPLOIT is terminal — overrides everything else.
        if has_foothold:
            return PHASE_EXPLOIT
        if progress >= _PANIC_AT:
            return PHASE_PANIC
        if progress >= _PIVOT_AT or has_high:
            return PHASE_PIVOT
        return PHASE_RECON

    def next_reminder(self, phase: str, *, time_remaining: float) -> str | None:
        """Return the reminder string for ``phase`` if not yet injected.

        Returns None when the phase has already been announced once — the
        loop should only inject the reminder on a phase transition.
        """
        if phase in self._injected_phases:
            return None
        self._injected_phases.add(phase)
        template = _REMINDER_TEMPLATES.get(phase)
        if template is None:
            return None
        return template.format(seconds_left=int(time_remaining))

    # --- internals ------------------------------------------------------

    def _read_findings(self, vault: Vault) -> list[Finding]:
        out: list[Finding] = []
        for rel in vault.list_notes("findings"):
            try:
                meta, _ = parse_note(vault._resolve(rel).read_text(), Finding)
            except (ValueError, OSError):
                continue
            out.append(meta)
        return out

    def _has_foothold(self, vault: Vault, findings: list[Finding]) -> bool:
        """A foothold is any verified credential OR a confirmed critical
        finding. Candidate (unconfirmed) findings are leads, not footholds.
        """
        for rel in vault.list_notes("creds"):
            try:
                parse_note(vault._resolve(rel).read_text(), Credential)
            except (ValueError, OSError):
                continue
            return True
        return any(f.status == "confirmed" and f.cvss >= _CRITICAL_CVSS for f in findings)
