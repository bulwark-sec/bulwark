# PyInstaller spec — the frozen, single-file HELLHOUND binary.
#
# Build:  uv run pyinstaller packaging/hellhound.spec --noconfirm
# Output: dist/hellhound
#
# A one-file binary is produced so the Tauri desktop shell can ship it as a
# single sidecar executable. It bundles the whole hellhound package — its
# data (prompts/, templates/, web/static/, data/), the dynamically
# string-imported submodules (engine-steps, the uvicorn app factory), and
# uvicorn's own dynamically loaded protocol/loop modules.
#
# Runtime note: the host still needs a Docker daemon (the Kali sandbox) and
# network egress — those are not, and cannot be, bundled.

import os

from PyInstaller.utils.hooks import (
    collect_data_files,
    collect_submodules,
    copy_metadata,
)

# SPECPATH is injected by PyInstaller — the directory holding this spec.
# Resolve everything off the repo root so the build works from any cwd.
_ROOT = os.path.abspath(os.path.join(SPECPATH, os.pardir))

datas = collect_data_files("hellhound")
# importlib.metadata.version("hellhound") is called in web/api/app.py — the
# package's dist-info must travel with the binary.
datas += copy_metadata("hellhound")
datas += copy_metadata("uvicorn")

hiddenimports = (
    # engine-steps + the "hellhound.web.api.app:create_app" factory are
    # imported by string, so static analysis misses them.
    collect_submodules("hellhound")
    # uvicorn loads its loop / http / websocket / lifespan impls by name.
    + collect_submodules("uvicorn")
)

a = Analysis(
    [os.path.join(SPECPATH, "entry.py")],
    pathex=[os.path.join(_ROOT, "src")],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    # Run the frozen interpreter in UTF-8 mode (PEP 540). Without it,
    # Path.write_text/read_text and open() default to the OS locale —
    # cp1252 on Windows — and any vault note / demo seed / report with a
    # non-cp1252 char (→, •, é) raises UnicodeEncodeError (a 500 in the
    # desktop app). This makes all text I/O UTF-8 regardless of locale,
    # instead of annotating every call site with encoding="utf-8".
    [("X utf8", None, "OPTION")],
    name="hellhound",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
