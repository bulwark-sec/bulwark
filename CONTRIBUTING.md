# Contributing to BULWARK

> Thanks for being here. BULWARK is an **AGPL-3.0** project — the
> strongest copyleft the FSF ships. By contributing, you agree your
> contributions are licensed under the same terms.

## How to file a good issue

Before opening an issue:

1. **Search the existing issues** (`is:issue is:open` filter). Your bug
   may be tracked already and have a workaround.
2. **Check the troubleshooting section of [INSTALL.md](INSTALL.md)**
   for the common failure modes (Docker missing, port 7331 in use, …).
3. **Reproduce against a fresh clone** when possible. The commit hash
   you tested against matters — BULWARK is moving fast.

When you file the issue, include:

- The output of `bulwark --version` (the build hash)
- Your OS + arch (`uname -a` or Settings → About on macOS)
- The exact command you ran, with the **literal arguments**
- The literal error text (not a paraphrase)
- If relevant: the engagement ID, the event timestamp, and the JSON
  of the failing tool call (the audit log captures it)

## How to file a security issue

**Do not** open a public issue for security bugs. Email
`security@getwark.com` (PGP key in [SECURITY.md](SECURITY.md)) with a
description, a reproducer, and the impact. We aim to acknowledge
within 48h and ship a fix in the next sprint.

## How to send a patch

1. **Open an issue first.** Small fixes can skip this; anything that
   touches the agent loop, the guards, the audit log, or the
   engine-step cascades should have an issue so we can discuss the
   approach before you write code.
2. **Branch off `main`** (the default). Name it `feat/<short-slug>`
   or `fix/<short-slug>`.
3. **TDD strict.** Write a failing test first, then the
   implementation, then refactor. The CI will reject code without
   tests.
4. **Conventional commits.** `feat:`, `fix:`, `chore:`, `docs:`,
   `build:`, `test:`, `refactor:`. One concern per commit.
5. **Quality gates** must pass locally before you push:
   ```bash
   uv run mypy src
   uv run ruff check src
   uv run pytest -m "not integration"
   bash scripts/build_frontend.sh
   ```
6. **Open a PR** against `main`. The PR description should:
   - Link the issue it closes (`Closes #123`)
   - Describe the user-visible change in one paragraph
   - List the test cases that prove the fix
   - Note any breaking changes or follow-ups

## Project conventions (the important ones)

The full list lives in [AGENTS.md](AGENTS.md). The few that bite every
new contributor:

- **No agentic frameworks** (LangGraph, LangChain, CrewAI, AutoGen,
  LiteLLM). The ReAct loop is hand-written on purpose.
- **No Docker socket mounted in the Kali container.** The host
  process talks to `/var/run/docker.sock`; the sandbox never has it.
- **The internal import package is `hellhound`.** The user-facing
  brand is **BULWARK**; the import path stays `from hellhound.x
  import …`. Don't introduce "hellhound" into user-facing text.
- **Domain exceptions don't carry the `Error` suffix**
  (`ScopeViolation`, not `ScopeViolationError`).

## Plugin work

The plugin spec lives in `docs/plugin-architecture-spec.md` (in the
private development repo). If you're working on a plugin that should
ship in the open-core:

1. Open an issue describing the capability and the threat model.
2. Wait for a maintainer to confirm the plugin belongs in the
   open-core (most capabilities ship as a paid plugin instead).
3. Build it as a separate Python package that depends on
   `bulwark-core`.

## License

By submitting a pull request, you agree to license your contribution
under the **AGPL-3.0** (the same license as the rest of the project).
The full text is in [LICENSE](LICENSE).
