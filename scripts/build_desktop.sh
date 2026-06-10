#!/usr/bin/env bash
# Build the HELLHOUND native desktop app (W12): .deb / .rpm / .AppImage.
#
# Pipeline:
#   1. scripts/build_binary.sh  -> dist-bin/hellhound (frozen FastAPI backend)
#   2. copy that binary to src-tauri/binaries/ under the Rust host triple,
#      where tauri.conf.json's `externalBin` expects the sidecar
#   3. cargo tauri build        -> src-tauri/target/release/bundle/
#
# APPIMAGE_EXTRACT_AND_RUN=1 is required: the AppImage bundler runs nested
# AppImages (linuxdeploy + its plugins) and they fail to self-mount in many
# environments — extract-and-run sidesteps that without needing FUSE.
#
# Fails loud (no silent skips) — see CLAUDE.md rule 6.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

for tool in cargo rustc; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "error: $tool not found on PATH — install the Rust toolchain (rustup)" >&2
    exit 1
  fi
done
if ! cargo tauri --version >/dev/null 2>&1; then
  echo "error: cargo-tauri not found — run 'cargo install tauri-cli'" >&2
  exit 1
fi

echo "[+] freezing backend (scripts/build_binary.sh)"
bash scripts/build_binary.sh

# tauri's externalBin resolves "binaries/hellhound" to a file suffixed with
# the Rust host target triple — e.g. binaries/hellhound-x86_64-unknown-linux-gnu.
target_triple="$(rustc -vV | sed -n 's/^host: //p')"
sidecar="src-tauri/binaries/hellhound-${target_triple}"
echo "[+] placing sidecar: $sidecar"
mkdir -p src-tauri/binaries
cp dist-bin/hellhound "$sidecar"
chmod +x "$sidecar"

echo "[+] bundling desktop app (cargo tauri build)"
cd src-tauri
APPIMAGE_EXTRACT_AND_RUN=1 cargo tauri build

echo "[+] desktop bundles ready: $repo_root/src-tauri/target/release/bundle/"
