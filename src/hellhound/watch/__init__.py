"""Watch mode — continuous monitoring of a target's external surface.

`hellhound watch <target>` does one lightweight recon pass (DNS, top-N
port probe, HTTP banner fetch), compares it against the previous baseline
(stored on disk), and emits / webhooks a diff when anything has changed
since last run. No Docker, no LLM, no per-run cost.

Operator runs it via cron / systemd timer for daily monitoring; the watch
loop itself is single-shot so it composes cleanly with any scheduler.
"""
