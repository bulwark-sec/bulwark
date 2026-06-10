# Installing BULWARK

BULWARK is an autonomous external-pentest agent with a local web UI. This guide
takes you from a clean machine to a running app — first the **2-minute demo**
(no Docker, no API key), then a **real engagement**.

> Reviewing the project for an assessment? See **[REVIEWER.md](REVIEWER.md)** for
> the pinned tag + what to look at. The setup below is the same.

---

## Prerequisites

| Tool | Version | Needed for |
|---|---|---|
| **Python** | **3.12** (3.13/3.14 are too new for some deps) | always |
| **[uv](https://docs.astral.sh/uv/)** | latest | always (env + runner) |
| **Node.js + npm** | 22+ | building the web UI |
| **Docker** | Desktop (macOS/Windows) or engine (Linux), running | a *real* run — **not** the demo |
| **LLM API key** | Anthropic / Kimi / DeepSeek / GLM | a *real* run — **not** the demo |

Prefer zero local build? Grab a prebuilt desktop bundle instead — see
[§4](#4-desktop-app-optional).

---

## 1. Install from source

```bash
git clone https://github.com/bulwark-sec/bulwark.git
cd hellhound

uv python install 3.12            # if you don't already have 3.12
uv sync                           # backend deps into .venv (editable install)
bash scripts/build_frontend.sh    # build the React UI -> src/hellhound/web/static
uv run bulwark run                # opens http://127.0.0.1:7331
```

> **Why the `build_frontend.sh` step?** The compiled UI (`src/hellhound/web/static`)
> is a gitignored build artifact. A packaged wheel (`uv build`) bakes it in
> automatically via a Hatch hook, but an editable `uv sync` does **not** — so on
> a source checkout you build it once with that script (needs Node), otherwise
> the page is blank.

---

## 2. First look — the demo (no Docker, no key, ~2 min)

The fastest way to see the whole pipeline with zero setup:

1. `uv run bulwark run` → the app opens at `http://127.0.0.1:7331`.
2. Press **⌘K / Ctrl-K** → run **“Spawn demo engagement”**.
3. Explore: **Run** (live event stream), **Flow** (the agent activity graph),
   **Graph / Board** (attack surface), **Findings** (the markdown vault — open a
   finding to see its frontmatter + structured report body).

No Docker, no API key, no target, no authorization paperwork.

---

## 3. A real engagement

A real run executes tools inside a hardened Kali Docker sandbox, under the scope
guard, against an authorized target. Three things on top of §1:

### 3.1 Get the Kali sandbox image

The app uses `ghcr.io/zertannax/hellhound-kali:kali-2026.05` (~2.2 GB, 40+
offensive tools). Docker uses a **local copy if present**, and only pulls when
it's missing. Pick whichever fits you:

- **Pull from the registry** (if you have access):
  ```bash
  docker login ghcr.io          # only if the package is private
  # the first engagement pulls it automatically — nothing else to do
  ```
- **Load from a file** (no registry, no build):
  ```bash
  docker load < kali.tar.gz     # an image someone exported with `docker save`
  ```
- **Build it locally** (no registry):
  ```bash
  docker build -f docker/Dockerfile.kali \
    -t ghcr.io/zertannax/hellhound-kali:kali-2026.05 docker/
  ```

Tag the local build with that exact name so the app finds it without a pull.

### 3.2 Set your LLM API key

Either enter it once in the app's **Settings** page (stored AES-GCM-encrypted at
rest) or export the provider env var before `bulwark run`:

```bash
export ANTHROPIC_API_KEY=sk-ant-...   # or DEEPSEEK_API_KEY / KIMI_API_KEY / GLM_API_KEY
```

### 3.3 A safe local target — the bundled lab

```bash
cd lab && docker compose up -d        # OWASP Juice Shop on http://localhost:3000
cd ..
```

The Kali sandbox runs in its own container, so target the address it can
**reach** — usually `http://host.docker.internal:3000` (or your host LAN IP),
not `localhost`. A ready scope template is in
[`lab/scope.example.yaml`](lab/scope.example.yaml).

> Only ever point BULWARK at infrastructure you are authorized to test.

### 3.4 Run it

In the **Setup** page: target → drop an authorization PDF (its sha256 is the
receipt) → key + budget → **Validate scope** → **Start**. Watch recon →
findings populate on `/run` and `/board`, and inspect the evidence on each
confirmed finding.

---

## 4. Desktop app (optional)

Prefer a native window with no Python/Node on your side? Download the latest
bundle (`.AppImage` / `.deb` / `.rpm`) from the
[Releases](https://github.com/bulwark-sec/bulwark/releases) page and launch it.
It still needs Docker + the sandbox image (§3.1) for a real run.

To build the desktop wrapper from source (needs Rust + Node):

```bash
bash scripts/build_desktop.sh
```

---

## 5. Verify your install

```bash
uv run pytest -q                      # ~2000 tests
uv run mypy src/hellhound tests       # clean
uv run ruff check src/hellhound tests # clean
```

> The only expected failures are in `tests/test_sandbox_tooling.py` — they need
> the Kali image pulled (§3.1). Everything else is green.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| **UI is blank / 404** | You skipped the frontend build — run `bash scripts/build_frontend.sh`. |
| `Unable to find image … kali` / pull `denied` | Get the sandbox image — see [§3.1](#31-get-the-kali-sandbox-image). |
| Dependency / syntax errors on `uv sync` | You're on Python 3.13/3.14 — use **3.12** (`uv python install 3.12`). |
| “Docker is not available” banner | Start Docker Desktop / the engine, then reload. |
| `npm: not found` during build | Install **Node.js 22+** (npm ships with it). |
| Target unreachable from the run | The sandbox can't see your host `localhost` — target `host.docker.internal` (§3.3). |
