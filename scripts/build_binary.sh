#!/usr/bin/env bash
# Freeze the HELLHOUND backend into a single-file binary: dist-bin/hellhound
#
# The frozen binary is the Tauri desktop shell's sidecar — it boots the
# FastAPI server exactly like the `hellhound` wheel entry point. The React
# frontend is built first so web/static/ gets bundled into the binary.
#
# Runtime note: the binary still needs a Docker daemon and network egress
# on the host — those cannot be bundled.
#
# Fails loud (no silent skips) — see CLAUDE.md rule 6.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

echo "[+] building frontend (bundled into the binary)"
bash scripts/build_frontend.sh

echo "[+] freezing backend with PyInstaller"
uv run pyinstaller packaging/hellhound.spec --noconfirm \
  --distpath dist-bin --workpath build-bin

echo "[+] binary ready: $repo_root/dist-bin/hellhound"
