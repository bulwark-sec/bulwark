"""Pulse suffix is attached as a second line by _attach_feedback_suffix."""
from pathlib import Path

from hellhound.agent.loop import LoopStats, _attach_feedback_suffix
from hellhound.vault.schema import Finding, HttpRequestEvidence
from hellhound.vault.store import Vault


def test_attach_feedback_suffix_appends_pulse_line_when_vault_populated(
    tmp_vault: Path,
) -> None:
    vault = Vault(tmp_vault)
    f = Finding(
        id="F-001", title="default-creds", host="10.10.10.5", port=80,
        cvss=9.8, status="confirmed",
        evidence=[HttpRequestEvidence(method="GET", url="http://10.10.10.5/")],
    )
    vault.write_note("findings/F-001-default-creds.md", f, "")

    stats = LoopStats(max_steps=30, step=12, notes_written=1, findings_written=1, spent_usd=0.04)
    out = _attach_feedback_suffix("nmap output here", stats, vault)

    lines = out.splitlines()
    assert lines[0] == "nmap output here"
    assert lines[1].startswith("[steps: ")
    assert lines[2].startswith("[vault: ")
    assert "F-001" in lines[2]


def test_attach_feedback_suffix_no_pulse_line_for_empty_vault(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    stats = LoopStats(max_steps=30, step=1, notes_written=0, findings_written=0, spent_usd=0.0)
    out = _attach_feedback_suffix("output", stats, vault)
    assert "[steps:" in out
    assert "[vault:" not in out
