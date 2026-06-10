"""vault_summary must cap the `hosts` list — a subfinder run on a wide
target can produce 200+ host notes; un-capped, every vault_summary call
would inject 30K+ tokens of low-signal subdomain inventory into the LLM
context. Cap at 30 (alive-first, tech-richest, then most-recently-touched).
"""

from pathlib import Path

from hellhound.agent.tools import _SUMMARY_TOP_HOSTS, _build_vault_summary
from hellhound.vault.schema import Host, serialize_note
from hellhound.vault.store import Vault


def _make_vault(tmp_path: Path) -> Vault:
    vault_root = tmp_path / "vault"
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        (vault_root / sub).mkdir(parents=True)
    return Vault(vault_root)


def _seed_host(
    vault: Vault, *, hostname: str, alive: bool = True,
    tech_stack: list[str] | None = None,
) -> None:
    h = Host(hostname=hostname, ip="10.0.0.1", alive=alive,
             tech_stack=tech_stack or [])
    vault.write_note(f"hosts/{hostname}.md", h, serialize_note(h, "x"))


def test_vault_summary_caps_hosts(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    for i in range(100):
        _seed_host(vault, hostname=f"h{i:03d}.htb")

    summary = _build_vault_summary(vault)

    assert len(summary["hosts"]) == _SUMMARY_TOP_HOSTS
    # counts must STILL reflect the full reality so the LLM knows there's more
    assert summary["counts"]["host"] == 100


def test_vault_summary_prefers_alive_hosts(tmp_path: Path) -> None:
    """Dead hosts crowd out the live ones if not ranked properly."""
    vault = _make_vault(tmp_path)
    # 30 dead + 10 alive — capped at 30 must include all 10 alive
    for i in range(30):
        _seed_host(vault, hostname=f"dead{i:03d}.htb", alive=False)
    for i in range(10):
        _seed_host(vault, hostname=f"alive{i:03d}.htb", alive=True)

    summary = _build_vault_summary(vault)
    alive_in_summary = [h for h in summary["hosts"] if h["alive"]]
    assert len(alive_in_summary) == 10, (
        f"all 10 alive hosts must be kept; got {len(alive_in_summary)}"
    )


def test_vault_summary_under_cap_returns_everything(tmp_path: Path) -> None:
    """Don't over-engineer — under the cap, behavior is unchanged."""
    vault = _make_vault(tmp_path)
    for i in range(5):
        _seed_host(vault, hostname=f"h{i}.htb")

    summary = _build_vault_summary(vault)
    assert len(summary["hosts"]) == 5
