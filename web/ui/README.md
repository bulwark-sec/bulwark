# BULWARK frontend (web/ui — `hellhound` codebase)

React 19 + Vite 8 + TypeScript + Tailwind v4 + TanStack Query +
Zustand + React Router. Lives behind the FastAPI backend at
`src/hellhound/web/api`.

## Dev workflow

Two terminals:

```bash
# Terminal 1 — backend (restart on Python edits)
uv run uvicorn hellhound.web.api.app:create_app --factory --port 7331

# Terminal 2 — Vite dev server with HMR
cd web/ui && pnpm install
pnpm dev
# → http://localhost:5173
```

Vite proxies `/api/*` → `:7331`, `/ws/*` → `ws://:7331` so the
frontend hits the backend transparently.

## Prod / single-command workflow

```bash
cd web/ui && pnpm build         # produces web/ui/dist/
cd ../.. && uv run hellhound run
# → http://127.0.0.1:7331 (browser auto-opens)
```

`hellhound run` boots uvicorn and serves `web/ui/dist/` as the SPA
shell. React Router routes (`/config`, `/run`, `/vault`, `/bench`)
fall back to `index.html` so direct-URL navigation works.

## Layout

```
src/
├── App.tsx              # Layout shell — sidebar nav + <Routes>
├── main.tsx             # Bootstrap — QueryClient + BrowserRouter
├── index.css            # Tailwind import + HELLHOUND palette
├── routes/
│   ├── Config.tsx       # Engagement form: target, PDF upload (auto-fills hash),
│   │                    # provider, API key, task. Two buttons: validate / start.
│   ├── Run.tsx          # Live WebSocket feed, step/tools/$ stats, connection pill
│   ├── Vault.tsx        # Engagement picker + file tree + markdown viewer
│   └── Bench.tsx        # Runs table, per-run boxes, compare two
└── lib/
    ├── api.ts           # fetch wrapper (apiGet / apiPost / apiUpload),
    │                    # fieldError() maps pydantic 422 onto form fields
    ├── ws.ts            # useEventStream() — auto-reconnect WS hook
    └── store.ts         # Zustand: engagementId + events buffer
```

## Path alias

`@/` resolves to `./src/` via `tsconfig.app.json` paths + Vite alias.
Use `import X from '@/lib/api'`, not relative `../../lib/api`.

## Backend contract

REST endpoints (full schemas in `src/hellhound/web/api/routes/`):

- `GET /health` — server up + version
- `POST /api/engagements` — validate scope dict, return canonical
  ScopeConfig (200) or pydantic errors (422)
- `POST /api/engagements/start` — same payload + provider/api_key/
  operator_task, returns `{engagement_id}` (202) and spawns the
  AgentLoop in a worker thread
- `POST /api/uploads/pdf` (multipart) — store + return `{path, sha256}`
- `GET /api/util/exit-ip` — ipify probe for auto-filling expected_ip
- `GET /api/vault/engagements` / `/{name}/tree` / `/{name}/file?rel=`
- `GET /api/bench/runs` / `/{name}/summary` / `/{name}/boxes` /
  `/{name}/boxes/{box}` / `/compare?a=X&b=Y`
- `WS /ws/events` — server-pushed JSON event stream

## Lint / build

```bash
pnpm lint        # ESLint flat config
pnpm build       # tsc -b && vite build
```
