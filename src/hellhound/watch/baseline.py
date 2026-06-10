"""Watch baseline — the snapshot of a target's external surface at one
point in time, plus the diff machinery that turns two snapshots into a
list of ADDED / REMOVED / CHANGED items.

Persistence is a single JSON file per target so an operator can `cat` it
or version-control it without needing the agent. The diff logic is pure
set math — no dependency on the scanner that produced the inputs.
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, Field


class Baseline(BaseModel):
    """One recon snapshot. Lists are sorted on save so a diff against the
    previous baseline is stable regardless of host iteration order."""

    target: str
    captured_at: datetime
    subdomains: list[str] = Field(default_factory=list)
    # host -> list of open TCP ports (sorted ascending)
    open_ports: dict[str, list[int]] = Field(default_factory=dict)
    # "host:port" -> banner string (Server header, banner grab, etc.)
    banners: dict[str, str] = Field(default_factory=dict)


class WatchDiff(BaseModel):
    """What changed between two baselines. Empty lists / dicts mean no
    change on that axis — see ``diff_is_empty``."""

    added_subdomains: list[str] = Field(default_factory=list)
    removed_subdomains: list[str] = Field(default_factory=list)
    added_ports: dict[str, list[int]] = Field(default_factory=dict)
    removed_ports: dict[str, list[int]] = Field(default_factory=dict)
    # endpoint -> (old_banner, new_banner). Only changed banners surface
    # here; identical and absent banners are filtered out by diff_baselines.
    changed_banners: dict[str, tuple[str, str]] = Field(default_factory=dict)


def load_baseline(path: Path) -> Baseline | None:
    """Return the persisted baseline at ``path`` or None on missing/corrupt.

    A corrupt baseline must not crash watch — treat it as "no baseline"
    so the next pass writes a fresh one rather than aborting the loop.
    """
    if not path.exists():
        return None
    try:
        raw = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    try:
        return Baseline.model_validate(raw)
    except Exception:
        return None


def save_baseline(path: Path, baseline: Baseline) -> None:
    """Write ``baseline`` to ``path`` as pretty JSON. Creates parent dirs."""
    path.parent.mkdir(parents=True, exist_ok=True)
    # Sort the volatile collections so identical snapshots produce identical
    # JSON — makes file-diff debugging trivial.
    payload = baseline.model_dump(mode="json")
    payload["subdomains"] = sorted(payload.get("subdomains", []))
    payload["open_ports"] = {
        host: sorted(ports)
        for host, ports in sorted(payload.get("open_ports", {}).items())
    }
    payload["banners"] = dict(sorted(payload.get("banners", {}).items()))
    path.write_text(json.dumps(payload, indent=2))


def diff_baselines(old: Baseline, new: Baseline) -> WatchDiff:
    """Compute the additive/removal/change diff between two baselines.

    Subdomains: set diff.
    Open ports: per-host set diff; new hosts contribute their full port
    list to ``added_ports``.
    Banners: only entries whose value changed.
    """
    old_subs = set(old.subdomains)
    new_subs = set(new.subdomains)
    added_subs = sorted(new_subs - old_subs)
    removed_subs = sorted(old_subs - new_subs)

    added_ports: dict[str, list[int]] = {}
    removed_ports: dict[str, list[int]] = {}
    for host in set(old.open_ports) | set(new.open_ports):
        old_p = set(old.open_ports.get(host, []))
        new_p = set(new.open_ports.get(host, []))
        added = sorted(new_p - old_p)
        removed = sorted(old_p - new_p)
        if added:
            added_ports[host] = added
        if removed:
            removed_ports[host] = removed

    changed_banners: dict[str, tuple[str, str]] = {}
    for endpoint in set(old.banners) | set(new.banners):
        old_b = old.banners.get(endpoint, "")
        new_b = new.banners.get(endpoint, "")
        if old_b and new_b and old_b != new_b:
            changed_banners[endpoint] = (old_b, new_b)

    return WatchDiff(
        added_subdomains=added_subs,
        removed_subdomains=removed_subs,
        added_ports=added_ports,
        removed_ports=removed_ports,
        changed_banners=changed_banners,
    )


def diff_is_empty(diff: WatchDiff) -> bool:
    """Return True when nothing changed since last baseline."""
    return (
        not diff.added_subdomains
        and not diff.removed_subdomains
        and not diff.added_ports
        and not diff.removed_ports
        and not diff.changed_banners
    )
