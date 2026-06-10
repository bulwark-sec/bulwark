# BULWARK — Reviewer guide

Thanks for reviewing BULWARK, an autonomous external-pentest agent. This page
is the fast path to (1) reading the code and (2) seeing it run.

> **Clone this:** `master` at tag **`v5.25.0-review-ready`**
> (`git clone … && git checkout v5.25.0-review-ready`). Feature branches are
> work-in-progress — review the tag.

---

## 0. What it is, in one breath

A hand-written ReAct loop drives a hardened Kali sandbox under a hard scope
guard. Every host/service/finding/credential is written to a markdown **vault**
(the single source of truth; the report is built from it, not from chat). Smart
**engine-step cascades** encode real exploitation tradecraft (LFI→RCE, SSRF→cloud
pivot, JWT/SAML/OAuth, AD ESC8/kerberoast…) so the LLM doesn't pay per variant.

Two things worth knowing up front because reviewers always probe them:

- **Scope is enforced before execution.** `ScopeGuard` (`src/hellhound/guards/`)
  validates every command/URL against `scope.yaml` and a destructive-command
  blacklist *before* it runs; egress is re-verified inside the sandbox.
- **Evidence discipline is enforced, including on the automated path.** A
  finding marked `status: confirmed` must carry reproducible proof — a real
  HTTP response code (100–599) or a command with real output. This is checked
  by `Finding.completeness_errors()` (`src/hellhound/vault/schema.py`) on the
  human/LLM write path **and** by `validate_finding()`
  (`src/hellhound/agent/engine_steps/_finding.py`) on every cascade. Cascades
  capture the *real* response status (`http_status_from`) or attach a real
  `CommandEvidence`; a confirmation that can't prove itself is not written as
  confirmed. (If you grep for fabricated `status=200`/`0` placeholders — that
  class of issue was the focus of the latest hardening pass.)

---

## 1. Bootstrap (clean machine)

Prereqs: **Python 3.12** (3.14 is too new for some deps),
**[uv](https://docs.astral.sh/uv/)**, **Node.js 22 + npm** (to build the web
UI). **Docker** and an **LLM API key** are needed only for a *real* run — the
demo (Walkthrough A) needs neither.

```bash
git clone https://github.com/bulwark-sec/bulwark.git && cd hellhound
git checkout v5.25.0-review-ready
uv python install 3.12          # if you don't already have 3.12
uv sync                         # backend deps into .venv (editable install)
bash scripts/build_frontend.sh  # build the React UI -> src/hellhound/web/static (needs Node+npm)
uv run bulwark run              # opens http://127.0.0.1:7331
```

> The frontend is a gitignored build artifact. `uv build` (wheel) bakes it in
> automatically via a Hatch hook, but an editable `uv sync` does **not** — so on
> a dev/review checkout build it once with the script above, or the UI is blank.

Run the test suite + types if you want the green baseline first:

```bash
uv run pytest -q              # the only expected failures are tests/test_sandbox_tooling.py
                              # (they need the prebuilt Kali image pulled — env-only)
uv run mypy src/hellhound tests   # clean
uv run ruff check src/hellhound tests   # clean
```

The LLM key can be entered once in the app's **Settings** page (stored
AES-GCM-encrypted at rest) or exported as the provider env var
(`ANTHROPIC_API_KEY`, etc.) before `bulwark run`.

---

## 2. Walkthrough A — the 2-minute demo (no target, no key, no Docker)

Best first look at the UI + data model with zero setup:

1. `uv run bulwark run` → the app opens.
2. Press **⌘K / Ctrl-K** → run **“Spawn demo engagement”** (or POST
   `/api/engagements/demo`). It seeds a fixture vault and replays a scripted
   run.
3. Watch **Run** (live event stream), **Flow** (the agent activity graph),
   **Graph/Board** (the attack surface), and **Findings** (the vault: open a
   finding to see frontmatter + the structured report body; incomplete bodies
   are flagged).

No Docker, no API key, no authorization paperwork.

---

## 3. Walkthrough B — a real run against the bundled lab

Run genuine cascades against an authorized local target (OWASP Juice Shop):

```bash
cd lab && docker compose up -d          # Juice Shop on http://localhost:3000
cd ..
# Edit lab/scope.example.yaml if needed, then point a new engagement at it.
```

In the app's **Setup** page (or via `scope.yaml`): point the target at the
address the **sandbox** can reach. The Kali sandbox runs in its own container,
so `localhost` there is the container, not your host — use
`http://host.docker.internal:3000` (or your host LAN IP) rather than
`localhost`. Drop the authorization PDF (any PDF; its sha256 is the receipt),
set your LLM key + budget, validate scope, start. Then watch recon → findings
populate, and inspect the evidence on each confirmed finding.

If the lab networking fights you, Walkthrough A (the demo) is the
guaranteed-working path to judge the UI, data model, and evidence flow.

`lab/scope.example.yaml` is a ready template (local target, egress check
disabled for a localhost lab). See its comments.

> **Note on egress:** real engagements verify the sandbox's exit IP matches a
> declared VPN IP (`egress:` block). For a localhost lab that check is relaxed
> in the example. Don't point this at anything you're not authorized to test.

---

## 4. Where to look (by review focus)

- **Offensive quality / tradecraft** — `src/hellhound/agent/engine_steps/`
  (the cascades), `src/hellhound/exploit/`, `src/hellhound/postex/`. Each
  cascade orders methods by reliability and captures real evidence.
- **Methodology & safety** — `src/hellhound/prompts/system.md` (the agent's
  brain: phases, anti-patterns, vault discipline), `src/hellhound/agent/loop.py`
  (the ReAct loop), `src/hellhound/guards/` (scope + egress + cost),
  `src/hellhound/sandbox/` (isolation: cap_drop ALL, read-only rootfs, no
  Docker socket).
- **Architecture & code** — `src/hellhound/agent/tool_schemas.py` +
  `engine_steps/__init__.py` (the registry that publishes cascades as LLM
  tools), `src/hellhound/vault/` (the markdown store + schema). mypy-strict,
  ruff-clean, ~2000 tests.
- **Roadmap** — `docs/plugin-architecture-spec.md` (open-core + paid capability
  plugins).

Questions / found something? That's the point — fire away.
