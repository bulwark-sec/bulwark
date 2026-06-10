"""Demo-mode replay runner — spins up a fake engagement that emits a
scripted sequence of events into the EventBus and seeds a vault with
realistic-looking findings.

The point: an evaluator (or the operator iterating on UI) can hit one
button and see the /run + /vault pages full of activity without paying
for an LLM, mounting Docker, or having a real target. Pure replay; no
sandbox, no scope guard, no audit log.

Two public surfaces:
- ``seed_demo_vault(vault_dir)`` writes the fixture Findings / Hosts /
  Credentials / Notes into ``vault_dir``. Idempotent: re-seeding the
  same directory does NOT duplicate.
- ``run_demo_script(script, publisher, engagement_id)`` pushes every
  ``DemoScriptStep`` to the publisher with its scripted delay. Safe to
  call from a daemon thread; publisher exceptions are swallowed so a
  disconnected subscriber doesn't abort the replay.
"""
from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hellhound.vault.schema import (
    Credential,
    Finding,
    Host,
    HttpRequestEvidence,
    ObservationEvidence,
    Service,
    serialize_note,
)

Publisher = Callable[[dict[str, Any]], None]


# --- Vault fixtures ----------------------------------------------------


def seed_demo_vault(vault_dir: Path) -> None:
    """Populate ``vault_dir`` with a realistic small set of vault notes.

    Idempotent: existing files are overwritten, so the same fixture set
    is always produced regardless of prior state.
    """
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        (vault_dir / sub).mkdir(parents=True, exist_ok=True)

    host = Host(
        hostname="juice-shop.htb",
        ip="10.10.10.42",
        alive=True,
        tech_stack=["nginx", "node.js", "express", "react"],
    )
    (vault_dir / "hosts" / "juice-shop.md").write_text(
        serialize_note(
            host,
            "# juice-shop.htb\n\nReachable on 10.10.10.42 — Nginx in front, "
            "Node/Express + React SPA behind.\n",
        ),
    )

    for svc, port, banner in (
        ("http", 80, "nginx/1.24.0"),
        ("https", 443, "nginx/1.24.0"),
        ("ssh", 22, "OpenSSH 9.0p1"),
    ):
        s = Service(
            host="juice-shop.htb", port=port, protocol="tcp",
            service=svc, banner=banner,
        )
        (vault_dir / "services" / f"{svc}-{port}.md").write_text(
            serialize_note(s, f"# {svc.upper()} on :{port}\n\nBanner: `{banner}`.\n"),
        )

    # Finding 1 — HIGH, .env exposed (from scan_low_hanging_files)
    f1 = Finding(
        id="F-001",
        title="Exposed .env file with secrets",
        host="juice-shop.htb", port=443, cvss=8.6,
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        status="confirmed", cwe="CWE-200",
        evidence=[
            HttpRequestEvidence(
                method="GET", url="https://juice-shop.htb/.env", status=200,
                excerpt="DATABASE_URL=postgres://admin:Hunter2!@db.internal/prod\nSECRET_KEY=s0meS3cret\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
            ),
        ],
    )
    (vault_dir / "findings" / "F-001-env-exposure.md").write_text(
        serialize_note(
            f1,
            "# Exposed .env file with secrets\n\n"
            "GET /.env → 200 — full environment file with DB credentials, "
            "JWT secret, and AWS keys. Disable the static handler for "
            "dot-files at the proxy layer (nginx `location ~ /\\.`).\n",
        ),
    )

    # Finding 2 — CRITICAL, AWS key in JS bundle (from js_recon_extract)
    f2 = Finding(
        id="F-002",
        title="Hardcoded AWS access key in JavaScript",
        host="juice-shop.htb", port=443, cvss=9.4,
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
        status="confirmed", cwe="CWE-798",
        evidence=[
            ObservationEvidence(
                text="AKIAIOSFODNN7EXAMPLE found in /assets/main.abc123.js "
                "(line 1247). Hardcoded into a `new AWS.S3({ accessKeyId, "
                "secretAccessKey })` call client-side.",
            ),
        ],
    )
    (vault_dir / "findings" / "F-002-js-secret.md").write_text(
        serialize_note(
            f2,
            "# Hardcoded AWS access key in JavaScript\n\n"
            "Production AWS keys shipped to every browser. Rotate, then "
            "move S3 ops to a server-side proxy with per-session IAM "
            "scoping.\n",
        ),
    )

    # Finding 3 — CRITICAL chain hypothesis combining F-001 + F-002
    f3 = Finding(
        id="F-003",
        title="[CHAIN] env disclosure + hardcoded AWS key -> S3 takeover",
        host="juice-shop.htb", port=443, cvss=9.8,
        status="candidate",
        evidence=[
            ObservationEvidence(
                text="Chain combines findings F-001, F-002: the .env "
                "exposure reveals the DB schema, while the hardcoded "
                "AWS key gives direct S3 access. Together the attacker "
                "can both dump the prod DB AND replace any S3 asset, "
                "trivially achieving full data-tier takeover.",
            ),
        ],
    )
    (vault_dir / "findings" / "F-003-chain.md").write_text(
        serialize_note(
            f3,
            "# [CHAIN] env disclosure + hardcoded AWS key -> S3 takeover\n\n"
            "Auto-generated chain hypothesis. Validate with a read of "
            "an arbitrary S3 object using the leaked AKIA key + an "
            "INSERT into a non-prod table using the leaked DB creds.\n",
        ),
    )

    # Credential — pulled from F-001 .env content
    c = Credential(
        host="db.internal", service="postgres", port=5432,
        username="admin", password="Hunter2!", source="found-in-config",
        verified=False,
    )
    (vault_dir / "creds" / "postgres-admin.md").write_text(
        serialize_note(
            c,
            "# Postgres admin creds (from leaked .env)\n\n"
            "Extracted from `/.env` (see F-001). Reach the DB via the "
            "agent's pivot listener — db.internal is not internet-exposed.\n",
        ),
    )


# --- Replay script -----------------------------------------------------


@dataclass(frozen=True)
class DemoScriptStep:
    """One scripted event: wait ``delay_s`` then publish ``event``."""

    delay_s: float
    event: dict[str, Any] = field(default_factory=dict)


# A ~30-second script that hits every event class the /run page renders.
# Timing is loose on purpose — the operator just needs to SEE the page
# populate; we don't need real-engagement realism.
DEMO_SCRIPT: tuple[DemoScriptStep, ...] = (
    DemoScriptStep(0.0,  {"type": "engagement.starting"}),
    DemoScriptStep(0.4,  {"type": "engagement.ready"}),
    DemoScriptStep(0.3,  {"type": "step.start", "step": 1, "max_steps": 30}),
    DemoScriptStep(0.6,  {"type": "tool.call", "step": 1, "name": "recon",
                           "args": {"target": "juice-shop.htb"}}),
    DemoScriptStep(2.0,  {"type": "tool.result", "step": 1, "name": "recon",
                           "preview": "alive · nginx/1.24.0 · 3 services · "
                           "node/express/react detected"}),
    DemoScriptStep(0.4,  {"type": "budget.spent", "step": 1,
                           "spent_usd": 0.012, "budget_usd": 5.0}),

    DemoScriptStep(0.5,  {"type": "step.start", "step": 2, "max_steps": 30}),
    DemoScriptStep(0.5,  {"type": "tool.call", "step": 2,
                           "name": "scan_low_hanging_files",
                           "args": {"target": "https://juice-shop.htb"}}),
    DemoScriptStep(2.5,  {"type": "tool.result", "step": 2,
                           "name": "scan_low_hanging_files",
                           "preview": "1 hit out of 30 probed paths — /.env 200"}),
    DemoScriptStep(0.3,  {"type": "tool.call", "step": 2, "name": "write_note",
                           "args": {"kind": "finding", "rel": "findings/F-001-env-exposure.md"}}),
    DemoScriptStep(0.3,  {"type": "tool.result", "step": 2, "name": "write_note",
                           "preview": "F-001 written"}),
    DemoScriptStep(0.4,  {"type": "budget.spent", "step": 2,
                           "spent_usd": 0.034, "budget_usd": 5.0}),

    DemoScriptStep(0.5,  {"type": "step.start", "step": 3, "max_steps": 30}),
    DemoScriptStep(0.5,  {"type": "tool.call", "step": 3,
                           "name": "js_recon_extract",
                           "args": {"target_url": "https://juice-shop.htb/"}}),
    DemoScriptStep(3.0,  {"type": "tool.result", "step": 3,
                           "name": "js_recon_extract",
                           "preview": "1 secret(s), 17 endpoint(s) across 4 script(s)"}),
    DemoScriptStep(0.3,  {"type": "tool.call", "step": 3, "name": "write_note",
                           "args": {"kind": "finding", "rel": "findings/F-002-js-secret.md"}}),
    DemoScriptStep(0.4,  {"type": "budget.spent", "step": 3,
                           "spent_usd": 0.061, "budget_usd": 5.0}),

    DemoScriptStep(0.5,  {"type": "chain.hypothesis", "step": 3,
                           "id": "F-003",
                           "name": "env disclosure + hardcoded AWS key -> S3 takeover",
                           "severity": 9.8,
                           "parents": ["F-001", "F-002"],
                           "trigger_finding_id": "F-002"}),

    DemoScriptStep(0.6,  {"type": "race.phase", "step": 3, "phase": "pivot",
                           "time_remaining_s": 1200}),

    DemoScriptStep(0.5,  {"type": "step.start", "step": 4, "max_steps": 30}),
    DemoScriptStep(0.5,  {"type": "tool.call", "step": 4, "name": "http",
                           "args": {"method": "GET",
                                    "url": "https://juice-shop.htb/.env",
                                    "extract": "AWS_*"}}),
    DemoScriptStep(1.5,  {"type": "tool.result", "step": 4, "name": "http",
                           "preview": "HTTP/1.1 200 OK — AKIAIOSFODNN7EXAMPLE confirmed"}),
    DemoScriptStep(0.4,  {"type": "budget.spent", "step": 4,
                           "spent_usd": 0.078, "budget_usd": 5.0}),

    DemoScriptStep(0.5,  {"type": "step.start", "step": 5, "max_steps": 30}),
    DemoScriptStep(0.3,  {"type": "tool.call", "step": 5, "name": "write_note",
                           "args": {"kind": "credential", "rel": "creds/postgres-admin.md"}}),
    DemoScriptStep(0.4,  {"type": "tool.result", "step": 5, "name": "write_note",
                           "preview": "credential added (source=found-in-config)"}),
    DemoScriptStep(0.4,  {"type": "budget.spent", "step": 5,
                           "spent_usd": 0.094, "budget_usd": 5.0}),

    DemoScriptStep(0.6,  {"type": "engagement.done"}),
)


def run_demo_script(
    script: list[DemoScriptStep] | tuple[DemoScriptStep, ...],
    *,
    publisher: Publisher,
    engagement_id: str,
) -> None:
    """Replay the script through ``publisher``, waiting each step's delay.

    Engagement-keyed events (``engagement.*``) get ``id`` injected so the
    subscriber can route them to the right run. Publisher exceptions are
    swallowed — a disconnected subscriber must not abort the replay.
    """
    for step in script:
        if step.delay_s > 0:
            time.sleep(step.delay_s)
        event = dict(step.event)
        if event.get("type", "").startswith("engagement."):
            event["id"] = engagement_id
        try:
            publisher(event)
        except Exception:
            # Subscribers come and go; missing one isn't fatal.
            continue
