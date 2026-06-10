"""Watch-mode notifier — formats a WatchDiff into operator-readable
markdown and pushes it to a generic JSON webhook.

The webhook body is shaped to be compatible with Slack incoming-webhook
URLs (top-level ``text``) while also carrying structured fields (target,
added/removed lists) for richer integrations.
"""
from __future__ import annotations

import httpx

from hellhound.watch.baseline import WatchDiff, diff_is_empty


def format_diff_markdown(target: str, diff: WatchDiff) -> str:
    """Return a human-readable markdown summary of ``diff`` for ``target``.

    Empty diff → one-line no-change message. Otherwise: per-axis sections
    with explicit ADDED / REMOVED / CHANGED labels.
    """
    if diff_is_empty(diff):
        return f"*{target}* — no change since last watch."

    lines: list[str] = [f"*BULWARK watch — {target}*"]

    if diff.added_subdomains:
        lines.append("")
        lines.append(f"🆕 *New subdomains* ({len(diff.added_subdomains)})")
        for sub in diff.added_subdomains:
            lines.append(f"  • {sub}")

    if diff.added_ports:
        lines.append("")
        lines.append("📡 *New open ports*")
        for host, ports in sorted(diff.added_ports.items()):
            ports_s = ", ".join(str(p) for p in sorted(ports))
            lines.append(f"  • `{host}` → {ports_s}")

    if diff.changed_banners:
        lines.append("")
        lines.append("🔁 *Banner / version changes*")
        for endpoint, (old, new) in sorted(diff.changed_banners.items()):
            lines.append(f"  • `{endpoint}`: {old} → {new}")

    if diff.removed_subdomains:
        lines.append("")
        lines.append(f"⬇️ *Removed subdomains* ({len(diff.removed_subdomains)})")
        for sub in diff.removed_subdomains:
            lines.append(f"  • {sub}")

    if diff.removed_ports:
        lines.append("")
        lines.append("🚪 *Closed / removed ports*")
        for host, ports in sorted(diff.removed_ports.items()):
            ports_s = ", ".join(str(p) for p in sorted(ports))
            lines.append(f"  • `{host}` → {ports_s}")

    return "\n".join(lines)


def notify_webhook(url: str, target: str, diff: WatchDiff) -> bool:
    """POST ``diff`` to ``url`` as JSON. Returns True iff the POST returned
    a 2xx; returns True without posting when the diff is empty (no spam).

    Body shape (Slack-compatible + structured):
      {
        "text": "<markdown summary>",
        "target": "<target>",
        "added_subdomains": [...],
        "removed_subdomains": [...],
        "added_ports": {...},
        "removed_ports": {...},
        "changed_banners": {...},
      }
    """
    if diff_is_empty(diff):
        return True

    body = {
        "text": format_diff_markdown(target, diff),
        "target": target,
        "added_subdomains": diff.added_subdomains,
        "removed_subdomains": diff.removed_subdomains,
        "added_ports": diff.added_ports,
        "removed_ports": diff.removed_ports,
        "changed_banners": {
            k: list(v) for k, v in diff.changed_banners.items()
        },
    }
    try:
        resp = httpx.post(url, json=body, timeout=10.0)
    except httpx.RequestError:
        return False
    return 200 <= resp.status_code < 300
