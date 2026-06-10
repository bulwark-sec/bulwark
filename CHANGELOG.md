# Changelog

All notable changes to BULWARK. The CLI command is `bulwark`; the
internal Python import package is `hellhound` (see AGENTS.md rule 8
for why the package name diverges from the user-facing brand).
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and [Semantic Versioning](https://semver.org/).

> **Status:** `v5.4.1-board-chain-parents` on `master`. Tauri-wrapped
> desktop app is the default launch path; the FastAPI sidecar boots
> behind a `BootGate` splash. The web UI ships a workspace-tabs strip
> above the TopBar, a dockable Inspector (⌘I), and a Figma-style
> Whiteboard at `/board` with auto-chains, severity coloring, live
> mode, and Markdown export.

---

## Unreleased — exploit-weaponization sprint (EXPLOIT-1/2/3)

The isolated remaining gap on live HTB runs was finds-but-does-not-weaponize:
the agent identified a vuln (e.g. CVE-2025-29927) then drifted into SSH
credential brute-force instead of running the exploit chain. Three changes
close it. Field re-measure (DeepSeek, 10.129.17.119 Next.js): the agent now
writes the CVE finding AND invokes `run_playbook(nextjs_middleware_bypass)`
to weaponize — the targeted behaviour change, confirmed.

### Added
- **Two CVE-chain playbooks** (`agent/playbooks.py`, registry now 12):
  - `nextjs_middleware_bypass` — CVE-2025-29927 `x-middleware-subrequest`
    auth bypass → loot protected APIs → foothold. Carries the literal
    header values (incl. the colon/repeat form that defeats the
    recursion-depth guard), not just the vuln class.
  - `ml_pickle_rce` — forge a `__reduce__` reverse-shell pickle, deliver via
    a model register/upload endpoint, trigger the load/predict that
    deserializes it → RCE → shell → user.txt → root.txt.
- **`weaponize_with_playbook` propagation rule** (`agent/propagation.py`): a
  candidate OR confirmed finding whose title carries a CVE/keyword (or whose
  CWE maps a chain) emits a `run_playbook(...)` suggestion, surfaced inline.
  Title keyword beats CWE so a precise CVE wins over the coarse fallback.
- **Weaponize-first checkpoint nudge** (`agent/loop.py`): `LoopStats` now
  tracks brute-force attempts (raw hydra/medusa/... or the `hydra_brute`
  cascade) and the set of `run_playbook` names invoked. Brute-forcing while a
  chain-mappable finding stays un-weaponized triggers the strongest checkpoint
  block; it goes silent once the matching playbook has run.

### Fixed
- **`run_playbook` enum drift** (`agent/tool_schemas.py`): the enum is now
  derived from `playbooks.list_playbooks()`. The stale hand-maintained list
  had hidden 5 of 10 weaponization playbooks (`lfi_exploit`, `creds_harvest`,
  `confirm_command_injection`, `ad_compromise`, `target_enum`) from the agent.

### Prompt
- `prompts/system.md`: weaponize-first discipline (exploit the identified
  vuln before any credential brute-force; brute-force is a last resort) +
  the two new playbooks listed in the playbook-first section.

## v5.4.1-board-chain-parents — 2026-05-26

### Fixed
- `/api/vault/engagements/{eng}/findings-summary` now scans the
  `evidence[].text` frontmatter (in addition to the body) when
  extracting chain parent IDs. Earlier shipper of `v5.4.0` would
  miss IDs on findings written with a compact body — confirmed on
  the demo replay where F-003 (a chain) returned `parent_findings: []`.
  One new regression test pins the evidence-only path.

## v5.4.0-board-real-utility — 2026-05-26

### Added
- **Auto chain edges on the Board.** New backend endpoint
  `GET /api/vault/engagements/{eng}/findings-summary` returns
  lightweight metadata + parent IDs extracted from chain finding
  bodies in one round-trip. Chain findings (`[CHAIN] ...`) render
  their implied attack ordering as dashed accent edges, deduped
  against user-drawn edges. Three pytest cases.
- **Severity + status badges** on every finding card: left-edge
  colour strip keyed off CVSS band, CVSS number pill in the header,
  `[CHAIN]` badge for chain findings, 2×2 px status dot
  (`confirmed` / `candidate` / `not_exploitable` / `false_positive`).
- **Live mode.** When the Board's engagement matches the currently
  running engagement, tree + summary refetch every 4s. Newly-arrived
  nodes get a 1.4s violet pulse ring (CSS keyframe, no framer-motion
  → 60fps). Small "LIVE" badge top-right with a pulsing green dot.
- **Markdown export.** New Download button in the floating toolbar.
  Computes connected components, topologically sorts each, emits a
  Markdown doc with one `## Chain N` section per component. Downloads
  as `<engagement>-board-<YYYY-MM-DD>.md`.

## v5.3.3-board-toolbar — 2026-05-25

### Added
- **Floating Board toolbar** restored top-left of the canvas (was
  dropped in v5.3.2 — operator feedback "c mega pratique et simple").
  Sits inside the canvas rather than stealing a structural column.
  4 tool buttons (Select V · Pan H · Connect C · Note N) + 3 actions
  (Center · Reset layout · Clear edges). Active state = `bg-panel-2`
  + accent text, no inset ring, no glow (visual restraint from
  v5.3.2 preserved).
- Tool semantics wired: **Note** click drops an editable note at
  the cursor; **Connect** persists until cancelled; **Pan** sets the
  grab cursor; Esc returns to Select.

## v5.3.2-board-quiet — 2026-05-25

### Changed
- **Board refactor — quiet visuals + 60fps drag.** Operator feedback
  on `v5.3.1`: "cucu gamer + manque de perf + pas simple d'utilisation".
  Three real problems addressed:
  - Drag, resize, and link-out now write to component state only;
    the board commits + persists to localStorage on pointerup, once.
    Was hitting `JSON.stringify` of ~30KB on every pointermove.
  - Node positions use `transform: translate(...)` instead of
    `left/top` — GPU-accelerated, doesn't invalidate layout per frame.
  - Edges layer derives positions from a memoised `effectiveNodes` so
    edges follow the live drag without re-querying state.
- **No more icon colour on cards.** Hairline borders, no shadow halo,
  no uppercase tracking-wide labels. Selected = 1px accent border.
- **Figma-style link drag.** Hover a card → small right-edge dot →
  drag onto another card to draw an edge. Dashed ghost line while
  in flight.

## v5.3.1-board-ux — 2026-05-25

### Added
- **Left tool palette** (48px rail) with Select / Pan / Connect / Note +
  Center / Reset / Clear-edges. (Re-thought to a floating dock in
  v5.3.3.)
- **Editable card bodies.** Double-click the body to enter an inline
  textarea. Esc cancels, blur or Cmd+Enter commits.
- **Resizable nodes.** Bottom-right diagonal-grip handle resizes each
  card (160×64 .. 520×360, clamped). Persisted alongside x/y in
  localStorage.

## v5.3.0-board — 2026-05-25

### Added
- **D: Whiteboard canvas at `/board`** (final sprint of the
  A+B+C+D visual overhaul). Free-form whiteboard where the operator
  drags findings around and connects them into attack chains.
  Findings auto-import from the active engagement.
  - Click-drag empty canvas → pan; mouse wheel → zoom toward cursor
    (scale clamped 0.3 .. 2.5).
  - Drag a node → move it (persisted per-engagement in localStorage
    as `hellhound.board.<engagement>`).
  - Shift-click two nodes → draws an edge with arrowhead.
  - Click an edge → select; `Delete` or trash bubble removes it.
  - Toolbar: add note · center · reset layout · clear edges.
- **BootGate splash.** Blocks the App from mounting until the
  FastAPI sidecar responds on `/health`. Polls every 400ms with
  `cache: 'no-store'`. Splash uses the BULWARK mark + a single
  status line, falls back to a Retry button after 30s. Closes the
  silent-empty-app-on-cold-boot trap that was burning operators
  on every relaunch.

## v5.2.0-inspector — 2026-05-24

### Added
- **C: Dockable Inspector.** Right-side panel that toggles via
  ⌘I or the PanelRight button in the TopBar. Resizable via a
  1px grabber on its left edge (280-720px, clamped). Persisted
  open/closed + width across reloads.
  - Renders whatever sits in `store.focusedItem`:
    - `kind: 'event'` — full payload as key/value rows + raw JSON
      with a Copy button.
    - `kind: 'vault-file'` — frontmatter as structured rows + body
      preview (shares the React Query cache with the Vault page).
  - `/run` clicks on a timeline event push that event to the
    inspector; the row gets a violet ring + tinted bg.
  - `/vault` file selection mirrors into the inspector.

## v5.1.0-tabs — 2026-05-24

### Added
- **B: Workspace tabs above the TopBar.** Browser-style strip
  between the Sidebar and the TopBar. Drag-reorder via framer-motion
  `Reorder`, middle-click or X to close. Each tab is a route
  (Config/Run/Flow/Vault/Bench, pinned) or a vault file the operator
  has drilled into (closeable). Clicking a vault finding opens a
  new tab so multiple findings can sit side-by-side.
- `useSyncTabsWithRouter()` hook keeps the strip in sync with every
  `navigate()` call (sidebar / palette / browser back-forward).
- Vault page selection is now URL-driven (`?engagement=&rel=`) so
  the URL is self-contained and tabs can encode it.

## v5.0.0-visual — 2026-05-24

### Added
- **A: Raycast-style visual revamp.** Dot-grid background on
  `body::before` (fixed, 22px). Layered shadow tokens
  (`--shadow-card`, `--shadow-hero`, `--shadow-accent` violet glow).
  `.surface-hero` and `.surface-live` utilities.
- `Card.accent` now uses `.surface-live` instead of an ad-hoc border;
  Run StatCard typography upgraded to 44px font-mono semibold.
- **Real BULWARK mark.** PNG from the marketing site (hourglass
  silhouette + violet glow) replaces the flat-triangle SVG. Used
  as favicon + brand mark in the sidebar.

## v4.10.0-cmdk — 2026-05-22

### Added
- **⌘K command palette** (Linear / Raycast convention).
  Slim 60px icon-only sidebar; every navigation now flows through
  the palette or a single hotkey. Fuzzy filter with subsequence
  match + word-boundary bonus.

## v4.9.0-clean — 2026-05-22

### Changed
- **Drop the liquid-glass aesthetic.** Reset to a Notion/Stripe-flat
  surface system: warm canvas, hairline borders, generous breathing
  room, violet reserved for primary CTA / active nav / focus / links.
  No glass, no aurora, no pulses. Resolves operator feedback "c'est
  cucu gamer".

## v4.8.x — liquid-glass experiments (rolled back)

A short detour into Apple-style "liquid glass" surfaces (heavy
backdrop-blur + aurora). Visibility on WebKitGTK turned out to be
unreliable, so the v4.9 "Clean" reset rolled it back.

- `v4.8.1-glass-visible` — 2026-05-21
- `v4.8.0-bulwark` — 2026-05-21
- `v4.7.1-glass-boost` — 2026-05-21
- `v4.7.0-liquid-glass` — 2026-05-21

## v4.6.x — Royal Violet palette + perf — 2026-05-19 .. 21

### Added
- **Royal Violet palette** ported from the marketing site. Light +
  dark themes with a `data-theme` attribute switch + persistence.
  Theme toggle in the TopBar.
- **Webapp rebrand HELLHOUND → BULWARK** (commit `1eb7fb7`).
  Codebase / CLI / package stay `hellhound` for backward
  compatibility; BULWARK is the user-facing product brand.

### Fixed
- **Saccades on theme switch + page nav.** Removed `backdrop-blur`
  from Sidebar / TopBar / Toast, removed layout-anim props, scoped
  the page-level transition to `html, body` only (was matching
  every Tailwind colour class on the page).
- **Light-mode contrast.** `--color-bg` was too close to
  `--color-panel`; fixed by introducing a warmer canvas + Card
  shadow tokens.

## v4.5.x — reliability + GUI bugs — 2026-05-15 .. 19

### Added
- **EventBus backlog deque** (256 entries) replayed on subscribe so
  late WS clients don't lose events.
- **`AgentLoop._compact_messages()`** trims old `tool_result` block
  content past 40 messages so long ReAct loops don't blow context.
- **Findings dedup** by `(host, port, normalized title)`; atomic
  `Vault.next_finding_id()` (thread lock + `O_EXCL` placeholder)
  so two concurrent callers can't get the same ID.

### Fixed
- 10 GUI bugs (1 P0, 7 P1, 2 P2) including: stale React Query cache
  on engagement switch, event-id collisions across filters, missing
  scroll-to-bottom on burst replay, WS double-subscribe.

---

## v4.0.1-web-polish — 2026-05-14

### Added
- Engagement status route (`GET /api/engagements/{id}/status`) + a live state
  pill on the `/run` page.
- `/run` polish: step dividers in the event feed; `engagement_id` persists
  across page reloads via `localStorage`.
- "Open in vault" link on `/run` + `?engagement=` URL param on `/vault` so the
  two pages cross-link.
- SPA fallback in `web/api/app.py` — `hellhound run` serves the built React
  frontend (`web/ui/dist/`) when present, else returns a build-instruction hint.

### Fixed
- Operator task is now wrapped with `build_bootstrap_message` on spawn (was
  passed raw), recovering the ~10 wasted bootstrap steps per engagement.

### Notes
- `web/ui/dist/` is still NOT built by default and NOT wired into the wheel
  build — `pnpm build` must be run manually. This blocks the Tauri wrap (W12).

## v4.0-web — 2026-05-13

### Added
- **Web app replaces the Textual TUI.** `hellhound run` now boots a local
  FastAPI server on `127.0.0.1:7331` and opens the browser (W13).
- FastAPI backend (W1–W8): `/health`, `EventBus` + `/ws/events` WebSocket
  broadcaster, `EventBusPublisher` thread-safe bridge from `AgentLoop`,
  `POST /api/engagements` (validate) + `/start` (spawn), `EngagementManager`
  (one worker thread per engagement), content-addressed PDF upload.
- React frontend (W5–W11): Vite + TS + Tailwind v4 + TanStack Query + Zustand.
  Four routes — `/config` (engagement form), `/run` (live WebSocket event
  feed), `/vault` (file tree + markdown viewer), `/bench` (runs + compare).
- `GET /api/util/exit-ip` — auto-detects exit IP to pre-fill `expected_ip` in
  the `/config` form (fixes BUG-WEB-001).

### Changed
- TUI ripped out (was Textual). `v3.12-tui-last` is the rollback tag.
- `engagement` module relocated out of `hellhound.tui` to `hellhound.engagement`.
- CLI surface frozen: `hellhound run` takes only `--host` / `--port` /
  `--no-browser`. All other config moved to the `/config` page form.

### Notes
- W12 (Tauri-wrap into a native desktop binary) is not done — deferred.

## v4-bench — 2026-05-12

### Added
- `hellhound bench run <list.yaml>` — iterates a YAML list of HTB
  boxes, drives `AgentLoop` per box via `build_engagement`, scans the
  vault for HTB-style 32-hex flags, asks the operator to confirm in a
  TUI modal, persists per-box JSON + a `summary.md`.
- `hellhound bench compare <run-a> <run-b>` — markdown delta table
  between two runs (pwn rate, avg steps, avg budget, engine-step rate,
  boxes that flipped).
- `BenchRunner` + TUI `BenchScreen` with `ConfirmFlagModal`. Threaded
  worker drives the runner; modal bounces to the UI thread via
  `call_from_thread` so the operator can confirm flag candidates
  without blocking the UI loop.
- `bench/boxes/htb-default.yaml` empty stub committed; operator curates
  the 10-box default list in a follow-up.
- `bench/runs/` directory committed via `.gitkeep`; per-run subfolders
  gitignored (large output).

### Notes
- Sprint 1 uses `kimi-code` only (validated on field tests, ~$0.50/box).
  Future sprints can pass `--model claude-opus-4-7` or run side-by-side.
- HTB API submission is intentionally not wired - operator confirms
  flag candidates manually after each box. Easy upgrade if abusively
  rate-limit-safe API access is later set up.
- Authorization PDF for bench runs is synthetic (HTB engagements do
  not need a signed contract). All other guards (scope, budget, egress,
  sandbox isolation) remain active.

---

## v3.11-esc8-relay — 2026-05-12

### Added
- `esc8_relay_chain` engine-step: atomic PetitPotam → ntlmrelayx →
  ADCS/LDAPS/SMB chain. One tool call delivers a PFX cert, NT hash,
  or LDAP-added DA user; auto-creates Credential (`source:
  ntlm-relay`) + auto-confirmed Finding (CVSS 9.8 / CWE-294).
- `RelayListener` (mirrors `ReverseListener`): managed
  impacket-ntlmrelayx daemon with log polling and PID-based cleanup.
  Self-registers in `Sandbox._relay_listeners`; tearable via
  `Sandbox.stop()` as a safety net.
- Bundled `PetitPotam.py` (topotam, MIT) under
  `src/hellhound/data/scripts/`; auto-uploaded to
  `/tmp/hellhound/scripts/PetitPotam.py` by `_seed_sandbox_assets`.
- `CredentialSource` literal extended with `"ntlm-relay"` (additive;
  old vaults load unchanged).

### Changed
- `Sandbox.stop()` now also tears down `_relay_listeners`.
- `system.md`: new addendum documenting when to invoke
  `esc8_relay_chain` and its arg surface.

### Notes
- Engine-step stops at the artifact. Post-relay PKINIT (`certipy auth
  -pfx`) and `secretsdump` remain agent-driven; the `next_hint` field
  spells out the next command.
- Six failure markers classify dead ends into Layer 3 tried/ notes
  with actionable hints (auth_logon_failure, relay_no_permission,
  port_in_use, target_unreachable, relay_target_invalid,
  coerce_blocked) plus a default `no_inbound_auth` for silent logs.

---

## v3.10 — Vault Pulse (vault as actively-consulted memory)

**Diagnosis**: 6 cycles on logging.htb (2026-05-11) showed vault R/W
ratios 0.13-0.50. recall() and list_notes() never invoked across
1697 audit events combined. Agent guesses credentials at step 358
while F-001 (anonymous LDAP bind) sits unread in the vault from
step 74 — 284 steps without a single vault consultation.

**Fix**: 3 mechanical layers, no LLM compliance required.

- **Layer 1 — Vault Pulse**: `[vault: H=.. S=.. F=.. C=.. T=.. ·
  top-3 findings]` suffix appended to every tool_result after the
  existing `[steps:]` line. Empty vault → no suffix. Top-K=3 findings
  sorted by CVSS desc with cred-hint when host:port matches.
- **Layer 2 — Tool Enrichment**: `[VAULT CONTEXT for <tool>
  target=<X>]` header prepended to tool results for `hydra_brute`,
  `login`, `http`, `recon`, `dir_brute`, `sqlmap_run`, `execute`.
  Lists creds, findings, and tried/failed attempts on the target.
- **Layer 3 — Failure Capture**: classifies tool results and writes
  `vault/notes/tried/<intent>_<target>.md` notes on access-denied,
  brute failure, sqli-not-injectable, etc. Dedups via update_note.

Token cost: ~$0.05 per 200-step run. Cache-safe (no system-prompt
mutation).

**Schema**: `TriedNote` dataclass (target, intent, status,
last_attempt, attempts).

**Files**: `src/hellhound/agent/failure_capture.py` (new), extensions
to `loop.py`, `tools.py`, `vault/schema.py`, prompt addendum in
`prompts/system.md`. 13 implementation tasks under TDD strict.

---

## v3.6-post-foothold — 2026-05-08

### Added

- **`target_shell` tool**: stateful PTY shell sessions on the target
  (post-foothold). Actions: spawn / run / close / list. Preserves cwd /
  env / exports across calls — unlike one-shot `execute()`. Backed by
  `pexpect.spawn` with a sentinel-based prompt boundary detector.
- **`reverse_listener` tool**: managed ncat listeners inside the sandbox.
  Actions: start / poll / stop / list. Auto-allocates from port range
  4444-4499. Per-listener buffered output via file with offset tracking.
  BLOCKED in stealth/paranoid (binding a port is inherently noisy).
- **`payload_gen` tool**: per-shell template registry covering bash /
  python / php / perl / jsp / ps1 / busybox. Kinds: reverse_shell /
  bind_shell / webshell. Defensive validation rejects shell-injection
  attempts in lhost.
- **`pivot` tool**: SOCKS5 forwarding through a foothold session via SSH
  dynamic forwarding. SECURITY GATE: `target_cidr` must be a subset of
  `scope.ips` and not overlap `scope.excluded` — out-of-scope CIDRs are
  refused to prevent pivot-driven scope escalation. BLOCKED in
  stealth/paranoid (outbound SSH from sandbox is loud).
- **`target_enum` playbook**: 7-step Linux post-foothold checklist
  (id / sudo -l / SUID / cron / netstat / env / Finding write).
- **`creds_harvest` playbook**: 5-step credential sweep
  (/etc/shadow / KeePass / SSH keys / grep secrets / write_note kind=cred).
- **`Finding.exploitation_chain`**: optional list of `ExploitStep` for
  structured multi-step writeups. Auto-rendered as a numbered list with
  evidence cross-refs in the report template.
- **`is_cidr_subset_of_scope`** helper in `guards/scope.py`: regression-
  tested CIDR-subset check used by pivot (and reusable for any future
  scope-bounded routing).

### Changed

- `Sandbox` now carries `_sessions` and `_listeners` registries.
  `Sandbox.stop()` closes both before killing the container — no
  daemon leaks across engagements.
- `agent/tools.py`: extracted `_profile_rank` and `_requires_profile_min`
  helpers from inline profile-check pattern. Retrofit `hydra_brute` to
  use the new helper. New tools (reverse_listener, target_shell+listener,
  pivot) reuse the helper consistently. sqlmap_run + dir_brute use clamp
  semantics (different pattern, intentionally untouched).

### Dependencies

- Added: `pexpect>=4.9` (runtime, MIT license).

### Tests

- New: ~50 unit tests across 4 new test files (postex_shell_session,
  postex_reverse_listener, postex_payload_gen, postex_pivot) + dispatch
  tests + playbook tests + CIDR-subset regression tests + report rendering tests.
- Total: 627 (master pre-v3.6) → 679 PASS.

### Tool & playbook counts

- Tools: 19 → 23 (+target_shell, +reverse_listener, +payload_gen, +pivot)
- Playbooks: 6 → 8 (+target_enum, +creds_harvest)

### Smoke gate

Acceptance: smoke #9 (HTB Three full-pwn — foothold + AWS metadata SSRF +
IAM creds harvest → root) AND smoke #10 (HTB Headless — LFI → user → cron
exploit → root). Both must terminate via `end_turn` natural, not `max_steps_reached`.
Operator-driven; not blocking the merge to master but required before tagging.

---

## v3.5.1-sandbox-tooling-fix — 2026-05-08

### Fixed

- **BUG-003 — nmap silently broken since v3 sandbox hardening.** The Kali
  `nmap` package ships `/usr/lib/nmap/nmap` with file capabilities
  (`cap_net_bind_service,cap_net_admin,cap_net_raw=eip`) that the kernel
  refuses to honor under `no-new-privileges`. exec() failed with EPERM,
  the wrapper exited 126, ALL nmap-based recon was silently broken — the
  agent fell back to `bash /dev/tcp` loops with no service version
  detection. Fix: `setcap -r /usr/lib/nmap/nmap` in Dockerfile.kali;
  nmap now runs as plain user, auto-falls-back to TCP connect scan
  (`-sT`) which doesn't need raw sockets.

### Added — sandbox arsenal expansion

The sandbox image was missing critical tools the agent expects to find.
Discovered during HTB Three run (the agent spent 80+ seconds searching
for SMB enum tools that weren't installed). Now installed:

- **SMB / AD enum**: `smbclient`, `samba-common-bin`, `cifs-utils`,
  `enum4linux`, `crackmapexec`, `impacket-scripts` (secretsdump, psexec,
  wmiexec, GetUserSPNs, GetNPUsers, etc.), `evil-winrm`, `responder`,
  `kerbrute` (Go binary)
- **Scan**: `masscan`, `rustscan`
- **Web enum**: `gobuster`, `whatweb`, `wfuzz`, `nikto`
- **LDAP**: `ldap-utils`
- **SNMP**: `snmp`, `onesixtyone`
- **Crack**: `john`, `hashcat`
- **Exploit DB**: `exploitdb` (provides `searchsploit`)

Image size: ~1.5 GB → ~2.2 GB. The sandbox is now genuinely "Kali in a
box" rather than a curated subset the agent had to work around.

### Tests

- `tests/test_sandbox_tooling.py` — 33 integration-gated tests asserting
  each tool exists AND can exec under production hardening flags
  (`--cap-drop=ALL`, `--security-opt=no-new-privileges`,
  `--user=hellhound`). Headline: `test_nmap_actually_runs_a_scan` —
  regression for BUG-003.

### Documentation

- `docs/bugs/2026-05-08-nmap-blocked-no-new-privileges.md` — full
  systematic-debugging investigation with kernel-level diagnostic.

---

## v3.5-exploit-primitives — 2026-05-06

### Added

- **`jwt_inspect` tool**: decodes JWT header+payload+signature, surfaces
  weakness hints (none alg, weak HMAC secret, HS-RS confusion candidate,
  kid traversal, jku spoofing, missing exp).
- **`jwt_forge` tool**: forges JWTs from inspected ones. Strategies: `none`
  (strip signature), `HS{256,384,512}` re-sign with weak secret, HS-RS
  confusion using server's RS public key (PEM auto-converted to DER) as HMAC secret.
- **`crack_jwt_secret` helper**: iterates a wordlist via pyjwt verifier,
  returns first matching HS secret (used internally before forge_jwt).
- **`crack_hash` tool**: offline wordlist cracker for md5/sha1/sha256/sha512
  (hashlib) and bcrypt (optional dep). Auto-identifies hash type by length+charset.
- **`upload_file` tool**: multipart upload with 4 MIME bypass strategies:
  `match`, `image_polyglot` (GIF89a prefix), `null_byte`, `double_ext`.
  Auto-extracts uploaded file URL from Location header / body patterns.
- **`lfi_exploit` playbook**: 5-step chain (traversal probes → /etc/passwd
  parse → PHP filter source disclosure → log poisoning → Finding with
  CWE-22→CWE-94 exploitation_chain).
- **rockyou-mini.txt** wordlist bundled (~50 KB top-10k passwords from SecLists,
  MIT-licensed) and seeded into sandbox at engagement start at
  `/tmp/hellhound/wordlists/rockyou-mini.txt`.

### Changed

- `_seed_sandbox_assets()` now uploads `rockyou-mini.txt` next to `common.txt`.
- System prompt: 4 new pattern sections (JWT exploit, hash crack, upload bypass, LFI playbook) with worked examples.
- Tools table at top of system.md gained 4 new rows (jwt_inspect, jwt_forge, crack_hash, upload_file).
- Playbook count: 5 → 6 (added lfi_exploit).

### Dependencies

- Added: `pyjwt[crypto]>=2.8` (runtime)
- Added: `bcrypt>=4.0` (dev — optional runtime fallback)

### Tests

- New: 22 unit (5 jwt_inspect + 4 jwt_forge none/patches + 3 jwt HS-RS/crack + 10 crack_hash + 6 upload_file + 4 lfi_exploit playbook + 8 dispatch + several prompt presence + 3 setup)
- Total: 554 → 603 PASS (mypy strict + ruff clean across all 87 source files)

### Tool & playbook counts

- Tools: 15 → 19 (+jwt_inspect, +jwt_forge, +crack_hash, +upload_file)
- Playbooks: 5 → 6 (+lfi_exploit)

---

## v3.3-cve-lookup · 2026-05-06

**Two coupled sprints — external CVE knowledge + http/profile polish.** The agent could only find bugs it derived from first principles. Now it queries an offline catalog on every fingerprint and gets severity-ranked PoC pointers. Plus three small fixes flagged during smoke runs.

### Shipped — v3.3 CVE lookup

- New module `src/hellhound/data/cve_catalog.py` with `lookup(component, version) → LookupResult` and `known_components()`. Module name dodges the `data/cves/` subpackage (Python doesn't tolerate same-name).
- Bundled JSON files under `src/hellhound/data/cves/<name>.json` — currently 5 components × 4-5 CVEs = 22 entries:
  - **express** (4): CVE-2024-29041 open redirect, CVE-2022-24999 qs prototype pollution, CVE-2024-43796 render() XSS, CVE-2024-43800 send redirect XSS
  - **nginx** (5): CVE-2022-41741/41742 mp4 module corruption, CVE-2021-23017 resolver heap overflow, CVE-2019-9511 HTTP/2 DoS family, CVE-2017-7529 range filter
  - **apache-httpd** (5): CVE-2021-41773 + 42013 path traversal RCE, CVE-2022-31813 mod_proxy headers, CVE-2024-38473 mod_proxy encoding, CVE-2017-5638 Struts S2-045
  - **php** (4): CVE-2024-4577 PHP-CGI Windows RCE, CVE-2022-31628/31629 phar issues, CVE-2024-1874 proc_open injection
  - **openssh** (4): CVE-2024-6387 regreSSHion, CVE-2023-25136 smartcard kex DoS, CVE-2023-38408 ssh-agent PKCS#11 RCE, CVE-2020-15778 scp injection
- New tool `cve_lookup(component, version)` returns severity-sorted (critical → high → moderate → low) results with PoC pointers. Alias-aware (case-insensitive: 'apache' = 'httpd' = 'apache-httpd' = 'apache2'). Version comparison via `packaging.version.Version`. Unparseable versions return all CVEs + `version_unknown=True` flag.
- Unknown component returns a hint listing known components so the agent can re-query.
- System prompt: new "CVE-aware fingerprinting pattern" section telling the agent to call `cve_lookup` immediately on every fingerprint signal (Server header / X-Powered-By / package.json / generator-meta).

### Shipped — v3.4 polish

- **`http(follow_redirects=False)`** — curl `--location` when set. Off by default because many auth-flow checks need to inspect the 30x itself (Location target, Set-Cookie on redirect).
- **`use_session=True` writes the jar back** — real apps rotate session cookies (CSRF in cookie, sliding session). v3.1 only read the jar; v3.4 also writes so subsequent requests don't carry stale cookies.
- **Profile-aware confirmation caps** — sqlmap_run / dir_brute / hydra_brute now respect `ScopeGuard.stealth_profile`:
  - dir_brute: paranoid → `-t 1`, stealth → `-t 2`, loud/normal → operator value clamped 1-50
  - sqlmap_run: stealth/paranoid floor `level=1, risk=1`, loud/normal keep operator escalation
  - hydra_brute: stealth/paranoid cap `max_attempts=5` (vs 10 default, 50 hard ceiling). Above 5 → `tool.error` with guidance to write a candidate finding or switch profile

### Tested

- 15 catalog tests (alias resolution, version filtering, sort, frozen dataclass)
- 5 dispatch tests (cve_lookup tool integration)
- 11 polish tests (follow_redirects, jar persistence, profile caps for the 3 wrappers)

### Stats

554 tests, ruff + mypy clean across 79 source files.

---

## v3.2-report-quality · 2026-05-06

**Reports now read like a professional pentest deliverable.** Pre-3.2 every finding ended with "See vendor guidance for the affected component." and the executive summary was a hardcoded "(see TUI completion screen)" placeholder. Sprint 6 fixes both.

### Shipped

- **Schema migration** — `Finding.cwe: str | None` (pattern `CWE-<digits>`) + `Finding.cvss_vector: str | None`. Both optional, backward-compatible with v3.1 vaults.
- **CWE library** (`src/hellhound/data/cwes.py`) — 20 entries covering OWASP Top 10 + common API issues: SQLi (CWE-89), XSS (CWE-79), OS Command Injection (CWE-78), Code Injection (CWE-94), Path Traversal (CWE-22), Information Disclosure (CWE-200), Improper Access Control (CWE-284), IDOR (CWE-639), Privilege Escalation (CWE-269), Mass Assignment (CWE-915), Session Fixation (CWE-384), Auth Brute-force / no rate limit (CWE-307), Weak Crypto (CWE-326), CSRF (CWE-352), SSRF (CWE-918), XXE (CWE-611), Resource Exhaustion (CWE-400), Source Code Exposure (CWE-540), Directory Listing (CWE-548), Hard-coded Credentials (CWE-798). Each entry: title + summary + actionable remediation (≥ 100 chars, references concrete primitives — no "see vendor guidance" placeholders).
- **Auto exec_summary** — `ReportEngine.render(exec_summary=None)` now builds a one-paragraph summary from vault contents: top findings (CVSS desc) + counts + risk verdict (CRITICAL/HIGH/MEDIUM/LOW). False-positives excluded. CLI's `_write_report` passes `None` by default.
- **Report engine + template** — `enriched_findings` wraps each finding with the resolved remediation lookup. Template renders CWE link to MITRE + CVSS vector + remediation (precedence: engagement-specific override → CWE library → generic placeholder).
- **System prompt** — worked Finding example now shows `cwe` + `cvss_vector` fields. CWE library reference table (16 most-common ids). CVSS vector worked example.

### Tested

- 7 CWE library tests: lookup hits/misses, OWASP Top 10 coverage truth-table, every entry has actionable remediation, frozen dataclass, sorted ids.
- 5 schema tests: cwe field, pattern validation, default None, cvss_vector accepted, YAML round-trip.
- 7 report engine tests: auto exec_summary mentions top finding + verdict, no-findings case, false_positive exclusion, explicit override, CWE remediation lookup, unknown CWE fallback, cvss_vector rendering, explicit remediations dict precedence.

### Stats

523 tests, ruff + mypy clean across 76 source files.

---

## v3.1-agent-leveling · 2026-05-06

**The agent crosses from "script kiddie" to "junior pentester."** Triggered by a code review of real engagement audit logs that identified six gaps: cold-start flailing, vault used write-only, profile system decorative, no auth-state testing, sqlmap/ffuf/hydra unused, no systematic OWASP coverage.

### Shipped (in 5 sub-sprints + 3 bug fixes)

**Sprint 2 — profile-aware recon + multi-signal evidence + token savings**

- `recon(intent, target)` tool wraps `stealth.catalog.resolve_command`. Profile (loud/normal/stealth/paranoid) finally drives flags: loud=`nmap -T4` + `subfinder -all -recursive`, paranoid=`nmap -T0` + passive subfinder, nuclei rate-limited per profile. Replaces hand-built shell strings.
- `Finding.evidence: list[Evidence]` (discriminated union over `HttpRequestEvidence` / `CommandEvidence` / `ObservationEvidence`). Multi-signal corroboration reads as professional write-ups. Backward compat: legacy string evidence auto-wraps as Observation.
- `execute` output capped at 3K head + 3K tail (was 50K). Pentest tools print summary at top, status at bottom — both ends preserved.

**Sprint 3 — HTTP state management**

- `login(url, body, headers)` POSTs creds, persists Set-Cookie via curl `--cookie-jar` at `/tmp/hellhound-session.cookies`.
- `http(..., use_session=true)` sends the cookie jar.
- `logout()` drops the jar.
- `auth_state_compare(url)` fetches twice (auth + unauth), returns structured diff with verdict heuristic — the IDOR detector. Without state mgmt the agent could only test ~30% of a web app's surface (unauthenticated). This unblocks broken-access-control / IDOR / privilege-escalation testing.

**Sprint 4 — Activate the Kali toolkit**

- `sqlmap_run(url, data?, cookie?, level=1, risk=1)` — parses sqlmap output for `{vulnerable, parameter, technique, payload, db_type}`.
- `dir_brute(target, wordlist_path?, extensions?)` — wraps ffuf, returns `{hits: [{path, status, size}]}` filtered to 200/30x/40x.
- `hydra_brute(target, service, userlist, passlist, max_attempts=10)` — `-t 1` + `-f` anti-lockout, hard cap 50, timeout-wrapped.

**Sprint 5 — OWASP playbooks**

- `run_playbook(name, target)` returns a structured markdown checklist:
  - `web_app_unauth` — first on every fresh web target
  - `web_app_authed` — after login (IDOR / privesc / mass assignment / session fixation)
  - `api_rest_audit` — OPTIONS / versioned endpoints / JWT / BOLA / rate-limit / verb tampering
  - `graphql_audit` — introspection / aliasing / depth / mutations
  - `low_hanging_files` — robots / sitemap / .git / .env / backups / /metrics / phpinfo / .svn
- Each step has tool_hint + rationale + on_signal. Replaces opportunistic testing with systematic OWASP-Top-10 coverage.

**Smoke-driven bug fixes**

- ScopeGuard no longer extracts hostnames from `--data*` body, `-H` header, `--cookie`, `-A` user-agent values. Runs showed 5+ false-positive scope.violation events per engagement on emails like `admin@juice-sh.op` inside POST bodies.
- Bundled wordlist (`src/hellhound/data/wordlists/common.txt`, 188 entries). `Sandbox.upload_text(path, content)` ships it via base64 transfer at engagement start. The Kali image doesn't ship `/usr/share/wordlists/*`.
- nmap `-Pn` skips ICMP host discovery. The sandbox runs `cap_drop=["ALL"]` (no CAP_NET_RAW), so default nmap pings before scanning and fails "Operation not permitted". Host already verified up by EgressGuard before agent starts; `-Pn` is safe.

### Smoke validation

Run on 2026-05-06 against OWASP Juice Shop, kimi-k2.6, profile=loud, budget=$1, max_steps=25:

- **6 confirmed findings** for $0.15 cumulatively
- Top: SQL Injection in `/rest/products/search` with full schema enumeration via UNION-based payloads (5 evidence entries showing the exploit chain)
- Notable: F-005 surfaced a **cryptocurrency seed phrase** exposed via `/api/Feedbacks/`
- Tool diversity: `vault_summary`, `run_playbook` ×2, `http` ×53, `write_note` ×8, `update_note` ×2, `sqlmap_run`, `dir_brute`, `recon`

### Stats

503 tests at sprint end (up from ~340 at start), ruff + mypy clean.

---

## v3-tui · 2026-05-06

**Replaces the questionary CLI wizard with an in-TUI ConfigScreen.** *(superseded by v3.1+v3.2 above)* Operator feedback was unambiguous: ConfigScreen rendering through CLI prompts before the alt-screen launches felt like two products glued together. The new flow opens the alt-screen on `hellhound run`, ConfigScreen collects every field, RunScreen takes over once ConfigScreen dismisses with a draft. One command, one TUI.

### Shipped (so far)

- `src/hellhound/tui/screens/config.py` — `ConfigScreen` (form: target, provider, API key, budget, profile, auth.pdf) + `ConfigDraft` dataclass. Validation surfaces inline errors, blocks dismiss until clean. Provider auto-pre-selected when exactly one env var is set.
- `src/hellhound/tui/screens/run.py` — `RunScreen` extracted from the old single-screen `HellhoundApp`. Owns the live widget grid (header, vault sidebar, feed, budget, footer) and the AgentWorker. Modals (Completion / Error / CancelConfirm) live next to it.
- `src/hellhound/tui/setup.py` — `build_engagement(cfg, *, provider, api_key, ...) -> EngagementBundle` does vault dir + sandbox start + egress check + AgentLoop construction. `EngagementSetupError` carries human-readable failure messages. Helpers: `env_var_for_provider`, `default_model_for_provider`, `default_thinking_for_provider`, `detect_providers_in_env`, `build_llm_client`.
- `src/hellhound/tui/app.py` — `HellhoundApp` becomes the multi-screen host. `on_mount` routes to ConfigScreen or directly to engagement setup based on `initial_cfg`. `_SetupStatusScreen` shows during the worker-thread setup; `_SetupErrorScreen` on failure.
- `src/hellhound/tui/worker.py` — `AgentWorker` now takes an explicit `handler` callable so the active screen receives events (decoupled from the App).
- `src/hellhound/config_builder.py` (new neutral location) + `src/hellhound/exit_ip.py` — extracted from the wizard package as pure helpers usable by ConfigScreen.
- `src/hellhound/agent/loop.py` — emits `llm.start` / `llm.end` events around each `provider.complete()` call (success + error paths), plus `reasoning` events for each non-empty `ReasoningBlock`. The TUI uses these to drive a spinner and a reasoning panel (next commit).
- `src/hellhound/cli.py` — minimal: `--scope` (optional) + `--engagements-dir` + `--user-message` + `--max-steps`. Drops `--tui`, `--no-tui`, `--provider`, `--budget`, `--stealth-profile`, `--thinking`, `--dry-run`, `--model`. CLI just parses, infers provider from env (when --scope), launches `HellhoundApp`.
- **Removed:** `src/hellhound/wizard/` (entire package), `tests/test_wizard_*.py` (3 files), `questionary` runtime dependency.

### Tested

- 19 ConfigScreen tests via Textual's Pilot driver: structure, defaults, provider auto-detect, button flow, validation truth table.
- 13 setup.py tests: provider helper lookups, env detection, vault dir creation, EgressDrift propagation, sandbox-start failure, container-egress drift triggers sandbox stop (no leak), bundle wiring.
- 22 config_builder + exit_ip tests (ports of the wizard tests).
- 4 loop tests for the new event types (`llm.start` ordering, `llm.end` on error path, reasoning emission, empty-block skip).
- 10 CLI tests rewritten for the minimal surface: routing, --scope flag, env-var provider inference, flag forwarding, report-on-bundle.

### Coming

- ReasoningPanel widget (separate from main feed; ◇ italic dim).
- HeaderBar spinner when `llm.start` fires, freeze on `llm.end`.
- DoneScreen with post-run chat REPL replacing CompletionModal.
- `AgentLoop.continue_with(message, *, extra_steps, extra_budget)` + `CostGuard.raise_budget(extra)` for the chat REPL.

---

## v2.1-wizard · 2026-05-04

**Ships an interactive `questionary` wizard as the new reactive default for `hellhound run`.** Operator feedback on V2 TUI flagged a more fundamental friction: the 8-flag invocation `hellhound run --scope X --provider Y --budget Z ...` is unfriendly for first-time use. V2.1 reduces the cold-start cost to a single command followed by a guided question flow.

### Shipped

- `pyproject.toml`: `questionary>=2.0,<3.0` runtime dependency.
- `src/hellhound/wizard/` package:
  - `_text.py`: `_slugify()` — normalizes free-text engagement names into
    filesystem-safe slugs. Documented empty-output and Unicode behavior.
  - `builder.py`: pure `build_scope_config(answers, *, today=None) -> ScopeConfig`
    — routes target to scope.domains/ips (IPv4 → /32, IPv6 → /128), derives
    engagement client slug, hardcodes `egress.provider="host-direct"` (V2.1 scope).
    `today` injectable for test determinism.
  - `prompts.py`: 5 inline validators (target, IP, budget, max_steps, CIDR list);
    `HELLHOUND_STYLE` (red `#ff6464` accents); `detect_providers()` from env vars;
    9 `ask_*` helpers (basic tier + advanced tier); `auto_detect_or_ask_exit_ip`
    via `api.ipify.org` with manual fallback.
  - `runner.py`: `run_wizard(cli_overrides) -> ScopeConfig` orchestrator;
    `_save_scope_atomic()` (`.tmp` + `os.replace()`); `_show_summary()`.
- `src/hellhound/config.py`: `compute_pdf_sha256(path) -> str` helper, streams
  in 64 KiB chunks for multi-MB PDFs. `Engagement.client` gained `min_length=1`
  to reject empty client names.
- `src/hellhound/cli.py`:
  - `--scope` is now optional. Absent → wizard. Present → V0 path unchanged.
  - `_collect_cli_overrides()`: forwards non-default flag values to the wizard
    so it skips the corresponding question.
  - `--budget`, `--provider`, `--stealth-profile`, `--user-message`, `--max-steps`
    pre-fill wizard answers when explicitly set.
  - On wizard `click.Abort` (operator says "no" at final confirm), exits 130.

### Tested

- 64 new tests across `test_wizard_builder.py` (15), `test_wizard_prompts.py` (28),
  `test_wizard_runner.py` (10), `test_config.py` (+5 PDF helper), `test_cli.py` (+2).
- Total tests: 253 (V2 baseline) → 317.
- mypy strict + ruff clean across 62 source files.
- All wizard tests run **offline** by monkeypatching the `ask_*` helpers —
  questionary's `prompt_toolkit` TTY requirement is sidestepped entirely.

### Manual smoke validation

- ✅ Smoke 4 — `hellhound run --scope <existing.yaml> --dry-run` (V0 path):
  unchanged behavior, all preflight checks pass, exit 0.
- ✅ Smoke 5 — `echo "" | hellhound run` (no-TTY): fail-fast with clear
  message, exit 2 (startup precondition).
- ⏳ Smokes 1-3 (basic-tier happy path, advanced-tier, `--budget` override):
  require an interactive TTY — operator validates before tagging.

### Known limitations (deferred)

- **LLM reasoning trace still not surfaced** in streaming output (V2.2).
- **No post-run discussion** — when the agent emits `end_turn`, the session
  ends. Continued conversation lands in V2.3.
- **`provider="host-direct"` hardcoded** in egress — alternative profiles
  (VPN-routed, etc.) are out of scope for V2.1.

### Backward compatibility

- `hellhound run --scope X.yaml`: V0 path, byte-for-byte identical.
- `hellhound run --tui --scope X.yaml`: V2 TUI continues to launch.
- `hellhound run` (no flags): **NEW** wizard launches.

### V2.x roadmap status

- ✅ **V2.1 wizard** — this release
- ⏳ **V2.2 streaming enrichi** — make LLM reasoning visible inline during the run
- ⏳ **V2.3 discussion post-run** — continue the conversation after `end_turn`

---

## v2-tui-live · 2026-05-04

**Ships a fullscreen Textual TUI as opt-in MVP via `--tui`.** First V2
sub-project. Operator feedback during manual smoke validation
identified UX gaps that make the TUI a poor default for the actual
pentest workflow; V2.1 will pivot to a wizard-style interactive CLI
that addresses them. The TUI is preserved in the codebase as opt-in.

### Shipped
- `pyproject.toml`: `textual>=0.85,<1.0` runtime dependency.
- `agent/loop.py`: optional `on_event: Callable[[dict], None] | None = None`
  field on `AgentLoop`. When provided, the loop pushes JSON-shaped event
  dicts at every dispatch / lifecycle transition (step.start, tool.call,
  tool.result, budget.spent, session.end). When None (default), V1
  behavior is byte-for-byte identical — locked in by a regression test.
- `cli.py`: `--tui` (opt-in, force on) and `--no-tui` (forward-compat,
  redundant with default) flags; `_should_use_tui()` helper; `run()`
  branches to V2 TUI only when `--tui` is explicit.
- `tui/` package:
  - `events.py`: per-event-type formatters with Rich color markup.
  - `widgets.py`: 5 widgets (HeaderBar, VaultSidebar, ChronologicalFeed,
    BudgetBar, FooterBar) wired by reactive props.
  - `worker.py`: `AgentWorker` runs the loop in a thread launched via
    `app.run_worker(callable, thread=True)` (the `@work` decorator
    requires DOMNode `self`, so we use the imperative API instead).
  - `app.py`: `HellhoundApp` mounts the layout, routes events from the
    worker to widgets, manages CompletionModal / ErrorModal /
    CancelConfirmModal.
  - `hellhound.tcss`: black + red theme, fixed 28-col sidebar.

### Manual smoke validation — what worked
- TUI launches without crashing on a wide TTY (≥120 cols).
- Header step counter and budget update live as the agent runs.
- Sidebar VaultSidebar refreshes when `write_note` succeeds.
- ChronologicalFeed renders tool calls and results with the right
  color coding.
- Completion modal shows the final text after `session.end`.
- `q` quits the modal cleanly.
- The full agent loop runs end-to-end and produces a quality finding
  (F-001 SQL injection in /rest/products/search, CVSS 7.5, evidence
  with URL-encoded UNION SELECT payload, full host frontmatter with
  alive=true and tech_stack populated).
- V0.5 mechanisms still fire correctly during a TUI run (checkpoints,
  scope.violation blocked, frontmatter validation).
- V1 thinking-mode still active inside the TUI (~$0.015 thinking
  tokens consumed per run).

### Manual smoke validation — what's missing (drives V2.1)
- **No copy/paste.** Textual takes over the terminal; selecting text
  with the mouse or `Ctrl+Shift+C` doesn't work. Operators need to
  copy findings, evidence, command output — currently impossible.
- **Scrollback shortcuts assume desktop keyboards.** The PgUp/PgDn
  bindings don't work on laptop keyboards without a Fn-cluster.
- **LLM reasoning is not piped into the feed.** The `reasoning` event
  formatter exists in `tui/events.py` but the agent loop never emits
  the event (Task 2 added 5 emit points, none for reasoning). The
  thinking trace is invisible.
- **No post-run discussion surface.** When the agent ends_turn, the
  completion modal shows the final text and the only action is `q`
  to exit. Operators want to continue the conversation ("how do I
  escalate this SQLi?") — there's no way to keep talking to the LLM.
- **Layout has dead vertical space.** The feed has lots of blank
  space when few events have fired; visual density is poor.
- **Default TUI ASCII art is missing.** The V0 banner (red eyes +
  fangs) flashes briefly before Textual takes over; the
  operator-provided custom ASCII art (a stylized hellhound head) is
  not integrated as a splash screen.

### Behavior change (technically a breaking change for V1 users)
- `--provider kimi-code` and a wide TTY no longer auto-launch the TUI.
  Operators who want the TUI now pass `--tui` explicitly.
- The `--no-tui` flag exists but is functionally equivalent to the
  default — kept for forward-compat with V2.1 (when the wizard
  becomes the reactive default and `--no-tui` reverts to plain V1
  streaming again).
- ClaudeClient unchanged. DeepSeek/GLM unchanged.

### Test count
- `pytest`: 248 → 253 (+5 new V2 tests across agent_loop, cli)
- mypy strict: clean (54 source files; +5 from V1's 49)
- ruff: clean
- TUI itself is NOT covered by automated tests — best-effort visual
  per spec. Manual smoke run was the only validation.

### Not changed
- Sandbox, ScopeGuard, EgressGuard, CostGuard, AuditLog plumbing
- Vault, ReportEngine, agent/tools.py
- LLMClient family, prompts/system.md
- audit.jsonl format — TUI events are ephemeral, never logged

### Out of scope (deferred to V2.1)
- **Wizard-style interactive CLI** (`v2.1-wizard`) — the actual
  reactive mode the operator wants. Streams text inline (allowing
  copy/paste and natural scrollback), shows reasoning visibly,
  enables post-run conversation with the LLM about the findings.
  This will replace the default behavior when shipped.

### Out of scope (deferred to other future sub-projects)
- Pilot-mode automated tests on the TUI itself (likely never; the
  TUI's value drops once V2.1 wizard ships)
- Cross-provider benchmark (`v1-benchmark`)
- DeepSeek/GLM thinking validation (`v1-multiprovider-thinking`)
- WAF awareness, payload encoding (`v1-offensive-capacity`)

---

## v1-llm-power · 2026-05-04

**Activates Kimi K2.6's native thinking mode via reasoning_content
roundtrip.** Second post-V0 sub-project. Reduces variance further than
V0.5 by giving the LLM scratch-pad reasoning that persists across
turns, and unlocks deeper findings (the smoke run produced an
auth-bypass finding alongside the V0.5-typical SQLi).

### Added
- `llm/base.py`: new `ReasoningBlock` content type joining
  `TextBlock | ToolUseBlock | ToolResultBlock` in the `ContentBlock`
  union. Carries provider-internal reasoning traces (Kimi K2.6
  reasoning_content, Claude thinking, DeepSeek-Reasoner reasoning).
- `llm/openai_compat.py`: `_parse_response` extracts
  `message.reasoning_content` into a ReasoningBlock prepended to the
  Response content list.
- `llm/openai_compat.py`: `_to_openai_messages` concatenates any
  ReasoningBlocks on an assistant Message into a message-level
  `reasoning_content` field, completing the round-trip with Kimi
  K2.6 thinking mode.
- `cli.py`: new `--thinking [adaptive|off]` flag with
  `_resolve_thinking()` helper for provider-aware defaults.
- `cli.py`: `_build_llm_client` now accepts `thinking` and routes
  it to ClaudeClient's construction-time parameter or to
  OpenAICompatibleClient's `extra_body={"thinking": {...}}`.
- `llm/claude.py`: ClaudeClient.__init__ accepts a `thinking`
  default (used by `complete()` when no per-call override is given).
  Mirrors the OpenAICompatibleClient pattern (extra_body at
  construction).
- `prompts/system.md`: new section 8 "Extended reasoning"
  instructing the model how to use scratch-pad thinking.
- `scripts/lab/smoke-batch.sh`: extended to 10 runs (was 5), pass
  threshold ≥9/10 (was ≥4/5), with chain-detection heuristic.

### Changed
- ReasoningBlock is filtered out of `final_text` (TextBlock isinstance
  check excludes it — verified by integration test).
- ReasoningBlock is NEVER written to `audit.jsonl` (provider state,
  not an action).

### Breaking changes
- `--provider kimi-code` without `--thinking` flag now defaults to
  `adaptive` (was `off` in V0.5). Cost goes UP (~3x for thinking
  tokens). Quality goes UP.
- Operators wanting V0.5 cost profile pass `--thinking off`.
- ClaudeClient unchanged from V0 — still defaults to `adaptive`.
- DeepSeek/GLM defaults are `off` — operator can opt in with
  `--thinking adaptive`.

### Validated (qualitative)
- 10-run batch executed against OWASP Juice Shop with
  `--provider kimi-code --thinking adaptive` on 2026-05-04. All 10
  runs terminated naturally with `end_turn`, 0 LLM errors, 18
  `agent.checkpoint` events fired, 5 scope violations correctly
  blocked, 0 `frontmatter_incomplete` rejections.
- Cumulative vault produced 3 distinct findings:
  `F-001-ftp-directory-listing`, `F-001-sqli-products-search`,
  `F-002-unauthenticated-admin-config`. The auth-bypass finding is
  qualitatively richer than anything V0.5 produced.
- The formal per-run ≥9/10 metric was UNAVAILABLE for this batch
  due to a scoring-script bug (`smoke-batch.sh` pointed at the
  wrong engagement-dir). Fixed in commit b4f32e1; future batches
  will produce the formal metric. The operator accepted the
  qualitative evidence in lieu of re-burning Kimi tokens to
  re-measure.

### Test count
- `pytest`: 236 → 248 (+12 new V1 tests across base, openai_compat,
  claude, cli, agent_loop)
- mypy strict: clean
- ruff: clean

### Not changed
- Sandbox, ScopeGuard, EgressGuard, CostGuard, AuditLog plumbing
- Vault, ReportEngine, agent/loop.py, agent/tools.py
- ClaudeClient internals beyond the new constructor parameter

### Out of scope (future sub-projects)
- DeepSeek-Reasoner / GLM thinking mode validation
  (`v1-multiprovider-thinking`)
- Cross-provider benchmark harness (`v1-benchmark`)
- WAF awareness, payload encoding (`v1-offensive-capacity`)
- Reactive / wizard CLI (`v2-reactive-cli`)
- Smoke-batch.sh runtime auto-detection of ops-net subnet
  (deferred V2 work — current implementation hardcodes 172.18/172.20)

---

## v0.5-stabilization · 2026-05-03

**Reduces Kimi K2.6 variance and enforces frontmatter completeness.** First
post-V0 sub-project. Targets the two failure modes observed across the
V0 smoke runs.

### Added
- `Frontmatter.completeness_errors()` on the schema base + per-subclass
  overrides (Finding.evidence required, Host.alive must be set,
  Credential must have password or hash — both treated strictly with
  `.strip() != ""` to prevent LLM bypass via empty strings).
- `agent/loop.py`: `LoopStats` dataclass tracking step, notes, findings,
  errors, spend. Drives the in-context feedback suffix appended to every
  successful tool result: `[steps: N/M · findings: X · notes: Y · spent: $Z]`.
- `agent/loop.py`: soft checkpoint message injected every 5 steps. Recaps
  run state and explicitly prompts `end_turn` if the model is done. Not a
  tool call → no step consumed.
- `prompts/system.md`: rewritten section 4 "Vault discipline" with two
  explicit rules (capitalize as you go + frontmatter completeness) and
  worked frontmatter examples for Host, Service, Finding, Credential.
- `agent/tools.py`: `write_note` dispatcher rejects incomplete frontmatter
  via a new `tool.error` variant (error=`frontmatter_incomplete`). The
  model sees field-level guidance and re-calls.
- `audit.jsonl`: new event type `agent.checkpoint` chains the per-injection
  stats snapshot (findings, notes, errors, spent rounded to 4 decimals).
- `scripts/lab/smoke-batch.sh`: 5-run validator for the success criterion
  (≥80% passes on Juice Shop with --provider kimi-code).

### Validated
- `./scripts/lab/smoke-batch.sh` ran on 2026-05-03 against OWASP Juice
  Shop on the operator's local lab. Result: **4/5 successes (80%)** —
  exactly hits the spec's critical threshold.
- The single failed run was caused by Kimi K2.6 hallucinating the wrong
  target IP (`172.18.0.1` instead of the user-message-specified
  `172.20.0.1`), then end_turn'ing after 16 steps without finding any
  reachable target. Pure LLM variance, not a HELLHOUND defect — the loop
  itself behaved correctly.
- The 4 successful runs averaged ~20 steps to completion, ~$0.05 each.
  Total batch cost: ~$0.25.

### Test count
- `pytest`: 230 → 236 (+6 new V0.5 tests)
- mypy strict: clean
- ruff: clean

### Not changed
- LLM client contract (Claude / OpenAI-compatible)
- Sandbox, ScopeGuard, EgressGuard, CostGuard, AuditLog plumbing
- Report engine and template
- CLI surface (`hellhound run` arguments unchanged)

### Out of scope (future sub-projects)
- Cross-provider benchmark harness (`v1-benchmark`)
- Kimi K2.6 adaptive thinking / `reasoning_content` round-trip (`v1-llm-power`)
- WAF awareness, payload encoding, lateral movement (`v1-offensive-capacity`)

---

## v0-smoke-passed · 2026-05-03

**First live lab run.** Target: OWASP Juice Shop on `172.18.0.1:3000`
(host loopback reached from inside the sandbox via Docker bridge gateway).
Provider: Kimi K2.6 for Coding via `--provider kimi-code`.

### Result
- 22 agent steps, terminated naturally with `end_turn` (well under
  `--max-steps 30`).
- 17 `execute` + 5 `write_note` calls; 0 LLM errors after step 0.
- 1 confirmed finding: SQL injection in `/rest/products/search?q=`
  (CVSS 7.5, read-only PoC, full reproduction steps).
- 4 additional endpoints flagged (FTP listing, version disclosure,
  robots.txt advert, /api stack trace).
- Audit chain hash:
  `d70cdf4d0e54834ac9606020b614f790e2bf9791ee26281cfafce331d4b98f4e`.

### Fixes from smoke run findings
- **`fix(scope)`** — `python3 -m json.tool` and `--module=foo.bar` were
  being parsed as out-of-scope hosts. Now stripped before host
  extraction. Three regression tests cover the exact pattern.
- **`fix(report)`** — Jinja2 `trim_blocks` was swallowing the newline
  between `**Scope:**` and `**Stealth profile:**` in the header.
  Replaced the `{% if %}` with a direct `(domains + ips) | join`
  expression.
- **`fix(report)`** — `Host.alive` defaulted to `False`, producing a
  misleading `Alive: no` for hosts the model just hadn't confirmed.
  Now tri-state `bool | None = None`; renders `unknown` when omitted.

### LLM client
- **`feat(llm)`** — `kimi-for-coding` provider end-to-end: dedicated
  endpoint at `api.kimi.com/coding/v1`, server-side User-Agent
  allowlist bypassed via `default_headers={"User-Agent": ...}`,
  Kimi K2.6 thinking-enabled-by-default disabled via
  `extra_body={"thinking": {"type": "disabled"}}` (avoids the
  `reasoning_content` round-trip protocol mismatch).

---

## v0-complete · 2026-05-03

**V0 ships.** All 10 phases complete; the agent runs end-to-end against a
Vulhub lab with `hellhound run --scope scripts/lab/scope.lab.yaml`.

---

## v0-phase10-complete · 2026-05-03

**Lab + ship-ready docs.**

### Added
- `scripts/lab/docker-compose.vulhub.yml` — Juice Shop (3000), DVWA (8081),
  WebGoat (8082) on `labnet` bridge. Reset with `down -v && up -d`.
- `scripts/lab/scope.lab.yaml` + `scripts/lab/LAB.txt` — local-loopback
  scope for dev runs (dummy authorization hash; documented as not for
  real engagements).
- `LICENSE` — proprietary placeholder until V1 OSS-license decision.
- `SECURITY.md` — responsible disclosure policy with threat model:
  what the safety layers DO defend against (rogue LLM, compromised
  target, audit forgery) and what they DON'T (compromised host).

### Note
- The `--encrypt-audit` CLI flag is V1 work (key-management decision
  needed before AES-GCM becomes the default).

---

## v0-phase9-complete · 2026-05-03

**CLI shipped.**

### Added
- `src/hellhound/cli_banner.py` — rich-rendered HELLHOUND ASCII (red eyes
  + red fangs) with status lines.
- `src/hellhound/cli.py` — `hellhound run` entrypoint with:
  - `--scope`, `--budget`, `--model`, `--stealth-profile`, `--max-steps`,
    `--user-message`, `--engagements-dir`, `--dry-run` flags
  - Dual egress check: host preflight + container-side authoritative
  - KeyboardInterrupt handler: audits `session.killed` + flushes partial
    report + exits 130
  - Exit codes: 0 OK, 1 generic, 2 startup, 130 cancelled
- 9 tests (3 banner + 6 CLI).

### Fixed
- `cfg: object` → `cfg: ScopeConfig` (no real import cycle); two
  `# type: ignore` suppressions removed.
- Magic 1000 in exec-summary truncation extracted to
  `_EXEC_SUMMARY_MAX_CHARS` constant.

---

## v0-phase8-complete · 2026-05-03

**Report engine.**

### Added
- `templates/report.md.j2` — pentest report Jinja2 template with header,
  exec summary + status grouping (`X confirmed / Y candidate / ...`),
  methodology, host/service tables, findings sorted by CVSS desc,
  credentials section (with explicit "rotate immediately" call-to-action),
  out-of-scope section, audit hash for verification.
- `src/hellhound/report/engine.py` — `ReportEngine.render()` walks the
  vault, collects each kind into typed lists (PEP 695 generic
  `_collect[T: Frontmatter]`), renders with `StrictUndefined` so missing
  template vars surface loudly. Skips malformed notes rather than
  crashing.
- 8 tests covering CVSS sort, status grouping, false-positive split into
  "Investigated and dismissed" section, credentials section conditional
  rendering, empty-vault no-crash, remediation merge, malformed-note skip.

---

## v0-phase7-complete · 2026-05-03

**Agent loop — the central piece wires everything together.**

### Added
- `src/hellhound/agent/tools.py` — 6 ToolSchemas (`execute`, `read_note`,
  `write_note`, `update_note`, `list_notes`, `search_vault`) + `dispatch_tool`
  router that NEVER raises (all errors → `(content, is_error)` tuple).
  Every dispatch logs `tool.call` AND outcome (`tool.result` /
  `tool.error` / `scope.violation`) to audit. Credential schema
  registered in the kind enum.
- `src/hellhound/agent/loop.py` — hand-written ReAct `for max_steps`
  loop:
  1. Pre-call CostGuard.will_exceed() — kill BEFORE the call would breach
  2. LLM call (with snapshotted message list)
  3. Post-call record() + check() fail-safe
  4. Stop reason routing: `pause_turn` resends, `tool_uses` dispatches,
     everything else returns final text
  5. Audit lifecycle: `session.start`, `session.end`, `session.killed`
     (4 reasons), `llm.error`
- `prompts/system.md` — 193-line MITRE-aware system prompt informed by
  the `red-team-tactics` skill: identity + ethical contract, 3-phase
  methodology (recon → vuln → low-hanging exploits) with explicit V0
  ceiling (no lateral movement, no persistence, no exploit chains),
  per-profile rules, tool surface table, vault discipline (status
  lifecycle), output discipline, stop conditions, 7 anti-patterns.
- `src/hellhound/agent/prompts.py` — `load_system_prompt()` cached via
  `@lru_cache` so re-reads don't hit disk.
- 11 + 11 + 11 = 33 tests across the three modules.

### Fixed
- Reviewer-flagged `assert ... is not None` patterns replaced with
  explicit `if X is None: raise RuntimeError(...)` so production
  `python -O` mode produces clear errors instead of NoneType crashes.
- AgentLoop `llm.error` path now also emits `session.killed` so audit
  logs have a clean termination event.
- Dead `_TERMINAL_STOP_REASONS` constant replaced with a comment
  documenting the fall-through routing pattern.
- `cache_write_input_tokens` now propagates from `Usage` through
  `CostGuard.record()` (1.25× input price); `_CACHE_WRITE_MULTIPLIER`
  constant added with provenance comment.
- `max_steps` reached now uses `session.killed` (consistent with other
  abnormal terminations).

---

## v0-phase6-complete · 2026-05-02

**Stealth profiles + tool catalog.**

### Added
- `src/hellhound/stealth/profile.py` — `@dataclass(frozen=True)
  StealthProfile` with 4 presets (loud/normal/stealth/paranoid). Each
  controls `nmap_timing`, `nuclei_rate`, `jitter_pct`,
  `recon_passive_only`, `requires_human_confirm_for_exploits`,
  `requires_tor`, `user_agent_strategy`. `ProfileName` re-exported from
  `hellhound.config` (single source of truth).
- `src/hellhound/stealth/catalog.py` — `resolve_command(profile, intent,
  target)` for 4 intents: subdomain_enum, port_scan, http_probe,
  nuclei_scan. Profile-aware: e.g., loud subfinder uses `-recursive`,
  stealth/paranoid restrict to passive sources only (crtsh, certspotter,
  hackertarget, alienvault, waybackarchive, dnsdumpster).
- 7 + 14 = 21 tests including immutability, all-profile coverage,
  ProfileName-from-config check.

### Fixed (defense-in-depth)
- **Shell-injection hardening** — every `target` passed to a builder is
  now `shlex.quote`-d. Even if ScopeGuard misses a malicious target
  (`acme.com; whoami`), the catalog produces an inert shell string.
  Two regression tests.
- Passive sources expanded from 3 to 6 standard subfinder sources.
- Documented `rotating_browser` strategy currently being a single fixed
  UA (V1 should sample from a pool — name is aspirational).

---

## [Unreleased]

### V1 backlog (next milestone)
- WAF/IDS detect → adaptive payload (Cloudflare, AWS WAF, Akamai signatures)
- Tor egress for paranoid profile (multi-day scheduled scans)
- Multi-IP distribution (residential proxy rotation)
- Cross-provider LLM benchmark (Claude vs DeepSeek V4 vs GLM 5.1 vs Kimi K2.6)
- Lateral movement web (SSRF pivot, exploit chaining)
- `--encrypt-audit` CLI flag (key-management decision required)
- Codec strategy refactor for EncryptedAuditLog
- License decision (Apache-2.0 vs BSL-1.1)
- GitHub Actions CI + public release

---

## v0-phase5-complete · 2026-05-02

**LLM clients.** Provider-agnostic abstraction + Anthropic SDK adapter with prompt caching.

### Added
- `LLMClient` abstract base with native tool-use dataclasses (`Message`, `TextBlock`, `ToolUseBlock`, `ToolResultBlock`, `Response`, `Usage`, `ToolSchema`) — `36faacf`
- `StopReason` literal alias covering 8 cases including `pause_turn`, `refusal`, `model_context_window_exceeded`
- `ClaudeClient` with **prompt caching** on the system prompt (`cache_control: ephemeral`), **adaptive thinking** opt-in, **effort** parameter (`low|medium|high|max|xhigh`) — `0ce58f8`
- `Usage.cache_write_input_tokens` field for accurate first-call cost accounting (writes are 1.25× normal) — `35c6e7d`
- 11 tests for ClaudeClient covering caching, thinking opt-in/out, effort opt-in/out, no-temperature future-proofing for Opus 4.7

### Discipline
- Modern Anthropic patterns only: no `temperature`/`top_p`/`top_k` (removed on Opus 4.7), no `budget_tokens` (deprecated)
- 105 tests passing, 94% coverage, mypy strict + ruff clean

---

## v0-audit-cleanup · 2026-05-02 *(no tag — between v0-phase4 and v0-phase5)*

**Transversal review fixes.** Addresses reviewer findings before Phase 5 starts.

### Added
- `CLAUDE.md` — captures conventions (PEP 695 generics, `# noqa: N818` policy, TDD discipline, anti-framework rule) for future Claude sessions — `9652ad7`
- `.pre-commit-config.yaml` — auto ruff fix + mypy strict + standard hooks — `7277272`
- `pytest-cov` in dev deps; baseline coverage 94%
- `Vault.update_note()` with frontmatter merge + body replace (Phase 7 prereq) — `899e3b7`
- `Credential` schema with `CredentialSource` enum (default-creds / leaked / found-in-config / weak-password / session-hijack / other) — `899e3b7`
- `AuditLog.iter_entries()` for symmetric API with `EncryptedAuditLog` — `d9af242`
- `EgressGuard.verify_from_sandbox(sandbox)` — authoritative container-side egress check — `b46b28d`
- `CostGuard.will_exceed(input, output, cached)` — pure pre-call gate — `b46b28d`

### Fixed
- **CRITICAL** EgressGuard was checking egress from the host process, not from inside the Kali container — wrong side of the isolation boundary. Now both checks exist; container-side is the authoritative one.
- `dalfox` added to Dockerfile (was in spec, missing from build) — `d900204`
- `curl-impersonate` arm64 silent failure now fails loud at build — `d900204`
- Deferred import in `EncryptedAuditLog.verify()` lifted to module level — `d9af242`

---

## v0-phase4-complete · 2026-05-02

**Sandbox.** Hardened Docker isolation with custom Kali image and iptables egress filter.

### Added
- `Sandbox` class with full hardening: `read_only=True`, `cap_drop=["ALL"]`, `security_opt=["no-new-privileges"]`, non-root user `hellhound`, tmpfs `/tmp`, disposable `--rm` — `9d3ac0f`
- Head/tail truncation on stdout (default 50KB, ~12k tokens)
- `Sandbox.default()` constructor (image=`hellhound/kali:latest`, network=`ops-net`)
- `Sandbox.execute(timeout=)` warns on V0 (SDK doesn't enforce timeout) — `c5a942d`
- `docker/Dockerfile.kali` — custom Kali rolling image (~1.5 GB vs Decepticon's 4-5 GB) with subfinder/httpx/nuclei/naabu/katana, sqlmap/ffuf/dirsearch/dalfox, nmap/hydra, curl-impersonate-chrome — `e3b67cb`
- `docker/compose.yml` + `docker/iptables-egress.sh` — `ops-net` bridge with default-DROP egress, ALLOW only resolved scope IPs + LLM provider hosts (Anthropic/DeepSeek/OpenAI) — `2a32cc0`
- Integration smoke test (`@pytest.mark.integration`)

### Fixed
- `exit_code = exec_result.exit_code or 0` → explicit `if not None else 0` (avoids conflating 0 with None)
- `stop()` swallows kill exceptions via `contextlib.suppress` — never raises

---

## v0-phase3-complete · 2026-05-02

**Audit log.** Tamper-evident hash chain + AES-GCM encryption at rest.

### Added
- `AuditLog` — append-only JSONL with SHA-256 hash chain (genesis = `"0"*64`), tamper detection via `verify()` — `d29b701`
- `EncryptedAuditLog(AuditLog)` — same chain semantics, each line is `base64(nonce_12 || ciphertext_with_tag)` AES-GCM. Wrong-key `verify()` now raises `ChainBroken` (not raw `InvalidTag`) — `0f82a2e`, `4e82d98`
- `iter_entries()` on both classes for symmetric consumer API
- `generate_key()` helper (256-bit AES-GCM)

### Fixed
- **CRITICAL** Payload override hole: `{seq, ts, prev_hash, **payload}` let callers forge chain fields. Now `{**payload, seq, ts, prev_hash}` — authoritative fields always win. Regression test added — `e19c523`
- `verify()` on missing file raised `FileNotFoundError` instead of `ChainBroken` — fixed
- `ts` switched from `time.time()` float to ISO-8601 UTC string for SOC2/audit tooling

---

## v0-phase2-complete · 2026-05-02

**Guards.** Three independent guards + destructive-command blacklist.

### Added
- `ScopeGuard` with `extract_targets()` for IPv4 + IPv6 + URL hostnames + bare hostnames; CIDR + wildcard (`*.acme.com`) + exclusion matching — `22b1be3`
- 10-pattern operation blacklist: `rm -rf /`, system-dir `rm -rf`, fork bomb, `dd` to disks (incl. `/dev/null`), `mkfs`, aggressive `nmap -T4/T5`, `nc -e` reverse shell, `curl|sh` / `wget|bash`, `eval $(...)`, `bash <(curl ...)` — `68970e9`, `d3f5d57`
- `CostGuard` with per-model pricing for 7 models (Claude Opus/Sonnet/Haiku 4.6/4.7/4.5 + DeepSeek V4 + GLM 5.1 + Kimi K2.6); cached-token discount; pre-call `will_exceed()` gate; rejects negative tokens — `a721e79`, `d650a40`, `b46b28d`
- `EgressGuard` with VPN drift detection — host-side `verify()` + container-side `verify_from_sandbox()` — `732fbe2`, `b46b28d`

### Fixed
- **CRITICAL** IPv6 silent bypass — `nmap 2001:db8::1` returned no targets so `check()` passed any IPv6 address. Added `_IPV6_CANDIDATE` regex validated through `ipaddress.ip_address` + bracketed-IPv6 URL handling — `da3f99b`

---

## v0-phase1-complete · 2026-05-02

**Config + Vault.** Pydantic schemas and markdown-backed memory.

### Added
- `ScopeConfig` — pydantic model parsing `scope.yaml` with `engagement / authorization / scope / egress / budget_usd / stealth_profile`. SHA-256-pattern validator on the authorization hash. Multi-error reporting in `load_scope()` — `4890992`, `76db08e`
- `Frontmatter` base + `Finding` (CVSS 0–10 validated, ID `^F-\d{3,}$`), `Host`, `Service` pydantic schemas with frontmatter round-trip via `serialize_note` / `parse_note` (PEP 695 generic) — `f53e2ab`, `5e8f625`
- `Credential` schema added during audit cleanup
- `Vault` class — `write_note`, `read_note`, `update_note`, `list_notes`, `search`, `rebuild_index` (CVSS-sorted findings table) — `28d23d6`, `42f0b4c`, `181f9be`
- Path traversal guard via `.resolve() + .is_relative_to(root)`
- Edge-case regression tests: body containing `---`, `Finding.id` <3-digit reject, CVSS boundary 0.0/10.0/10.1

### Fixed
- Test functions missing `-> None` (mypy strict) — fixed
- `types-PyYAML` added to dev deps so mypy passes on `import yaml` — `76db08e`

---

## v0-phase0-complete · 2026-05-02

**Project setup.** uv-managed Python 3.12 project skeleton.

### Added
- `pyproject.toml` with deps (anthropic, openai, docker, pydantic, pyyaml, jinja2, cryptography, rich, click, httpx) and dev deps (pytest, pytest-cov, ruff, mypy strict)
- `src/hellhound/` package layout with `__init__.py` reading version from installed metadata
- `tests/conftest.py` with `tmp_vault` fixture
- `py.typed` marker for PEP 561 compliance
- `pytest-asyncio` with `asyncio_mode = "auto"` declared explicitly
- `uv.lock` for reproducible installs

---

## Pre-implementation · 2026-05-02

### Added
- Design spec: `docs/superpowers/specs/2026-05-02-hellhound-design.md` (V0 architecture)
- Implementation plan: `docs/superpowers/plans/2026-05-02-hellhound-v0.md` (28 tasks across 10 phases, ~4290 lines)
- Brainstorm pivot from working name "WRAITH" → "HELLHOUND" (PyPI conflict resolution)

---

## Tags

| Tag                       | Date       | Phase                                                  |
| ------------------------- | ---------- | ------------------------------------------------------ |
| `v0-complete`             | 2026-05-03 | All 28 tasks done; ready for first lab run             |
| `v0-phase10-complete`     | 2026-05-03 | Vulhub lab + LICENSE + SECURITY.md                     |
| `v0-phase9-complete`      | 2026-05-03 | CLI banner + `hellhound run` entrypoint                |
| `v0-phase8-complete`      | 2026-05-03 | Report engine (Jinja2)                                 |
| `v0-phase7-complete`      | 2026-05-03 | Agent loop + MITRE-aware system prompt + tool dispatcher |
| `v0-phase6-complete`      | 2026-05-02 | Stealth profiles + tool catalog                        |
| `v0-phase5-complete`      | 2026-05-02 | LLM clients (Claude SDK + prompt caching)              |
| `v0-phase4-complete`      | 2026-05-02 | Sandbox (Docker hardening + iptables egress filter)    |
| `v0-phase3-complete`      | 2026-05-02 | Audit log (hash chain + AES-GCM)                       |
| `v0-phase2-complete`      | 2026-05-02 | Guards (Scope/Cost/Egress + 10-pattern blacklist)      |
| `v0-phase1-complete`      | 2026-05-02 | Config + Vault                                         |

---

[Unreleased]: https://github.com/Zertannax/hellhound/commits/feat/v0
