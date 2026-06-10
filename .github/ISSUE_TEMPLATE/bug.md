---
name: Bug report
about: Something is broken and you can reproduce it
title: "[bug] "
labels: bug
assignees: ''
---

## What happened

A clear description of the bug.

## What you expected

A clear description of what you expected to happen.

## How to reproduce

The exact steps to reproduce the behaviour. **Command-line invocations
are best** — paste the literal command, the literal output, and the
literal exit code.

```bash
# 1. The command you ran
bulwark run --scope ./scope.yaml
# 2. The output (or the relevant slice)
# 3. The exit code
```

## Environment

- BULWARK version (`bulwark --version`)
- OS + arch (`uname -a` / Settings → About on macOS)
- Docker version (`docker --version`)
- Python version (`python3 --version`)
- LLM provider + model (e.g. `anthropic / claude-sonnet-4-6`)
- Engagement target (with the authorisation chain, not the IP)

## Logs

If relevant, attach:

- The audit log excerpt around the failure
  (`~/.bulwark/engagements/<id>/audit.jsonl` — redacted for secrets)
- The browser DevTools network tab for a UI bug
- The Tauri shell log for a desktop-app bug

## Fix attempts

What you already tried, and what happened.
