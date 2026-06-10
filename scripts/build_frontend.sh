#!/usr/bin/env bash
# Build the React frontend into the Python package.
#
# Vite (web/ui/vite.config.ts) emits to src/hellhound/web/static/, which the
# wheel ships so `hellhound run` serves the UI from any directory. This script
# is also invoked automatically by the Hatch build hook (hatch_build.py) on
# `uv build`, so a normal release never needs to run it by hand.
#
# Fails loud (no silent skips) if Node/npm are missing — see CLAUDE.md rule 6.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ui_dir="$repo_root/web/ui"

if ! command -v npm >/dev/null 2>&1; then
  echo "error: npm not found on PATH — install Node.js to build the frontend" >&2
  exit 1
fi

echo "[+] building BULWARK frontend (web/ui -> src/hellhound/web/static)"
cd "$ui_dir"

# Reproducible install (lockfile) when present + fresh. Fall back to
# `npm install` if `npm ci` fails — common when the lockfile is out of
# sync with package.json. The fallback is loud, not silent: we print a
# clear warning so the user knows the build diverged from the
# lockfile-pinned state.
if [ -f package-lock.json ]; then
  if ! npm ci 2> /tmp/npm_ci_stderr.log; then
    echo "[!] npm ci failed — lockfile may be out of sync with package.json" >&2
    echo "[!] falling back to npm install (this rebuilds the lockfile)" >&2
    echo "[!] stderr from the failed ci was:" >&2
    sed 's/^/    /' /tmp/npm_ci_stderr.log >&2 || true
    rm -f /tmp/npm_ci_stderr.log
    npm install
  fi
else
  npm install
fi

npm run build
echo "[+] frontend build complete: $repo_root/src/hellhound/web/static"
