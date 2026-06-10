# AGENTS.md

> Working conventions for AI agents (and humans) editing this repository.
> Keep this file small, public-friendly, and additive — anything private or
> product-internal belongs in a separate (private) document, not here.

## What this project is

BULWARK — autonomous external penetration test agent. CLI + desktop
app + React web UI. See [README.md](README.md) for the user-facing
overview and [docs/](docs/) for the public specs and roadmaps.

## Hard rules

1. **No agent frameworks.** No LangGraph, LangChain, CrewAI, AutoGen,
   LiteLLM. The agent loop is a hand-written `for`. This is the
   project's defining anti-pattern (see [Philosophy](README.md#-philosophy)).
2. **No Docker socket mounted in any container.** The host process
   talks to `/var/run/docker.sock`; the Kali container never has it.
3. **TDD strict.** Test first → verify it fails → minimal implementation
   → verify it passes → commit. No code without a test, even for
   "trivial" changes.
4. **Conventional commits.** `feat:`, `fix:`, `chore:`, `docs:`,
   `build:`, `test:`, `refactor:` — that's the vocabulary.
5. **Feature branches off `master`.** `feat/<name>` for new work,
   `fix/<name>` for bug fixes. Merge to `master` with a tag.
6. **No silent skips.** Fail loudly with a clear message; never
   degrade silently.
7. **Web app = single command.** `bulwark run` boots the local
   FastAPI server and opens the browser. No new flags — surface
   configuration as form fields on the `/config` page.
8. **Single Python import package.** The CLI command is `bulwark`.
   The internal package name (`hellhound`) is plumbing — do not
   introduce it into user-facing text, UI, or new docs.

## Code conventions

- **Python 3.12** is required; PEP 695 generics are idiomatic
  (`def fn[T: Bound](...)`, never `TypeVar`).
- **Type hints on every public function**, full signatures on
  every test (`def test_x() -> None`).
- **Imports at module level only.** Never `def f(): from x import y`.
- **Domain exceptions do not carry the `Error` suffix**
  (`ScopeViolation`, `BudgetExceeded`, …) — they describe a failure
  mode, not a generic error. Use `# noqa: N818` on the class line.
- **Error messages** are lowercase noun-phrases and include the
  offending value in single quotes.
- **No new `# noqa` codes** without a one-line comment justifying
  the suppression.

## Quality gates

A commit is mergeable only if all of these are green on CI:

| Gate | Command |
|---|---|
| mypy strict | `uv run mypy src` |
| ruff | `uv run ruff check src` |
| Unit tests | `uv run pytest -m "not integration"` |
| Frontend build | `bash scripts/build_frontend.sh` |

## Where things live

```
src/hellhound/         Python source (CLI, FastAPI sidecar, engine, vault, guards)
web/ui/                React + Vite + Tailwind v4 frontend
docs/                  Public specs and roadmaps
scripts/               Install + build + CI scripts
tests/                 pytest unit tests (Docker-mocked where applicable)
```

## Pre-commit hook

A `pre-commit` config (`.pre-commit-config.yaml`) wires mypy and ruff
into `git commit`. Install it once with `pre-commit install` after
cloning. Skip with `--no-verify` only when you've already run the
gates locally.
