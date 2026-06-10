"""Hatch build hook — bakes the React frontend into the wheel.

Runs `scripts/build_frontend.sh` before the wheel is assembled so the packaged
`src/hellhound/web/static/` directory always contains a fresh build. The
matching `artifacts` entry in pyproject.toml then force-includes that
(gitignored) directory into the wheel.

The hook is registered only for the `wheel` target, so `uv sync` / `uv run`
(editable installs) never trigger an npm build. It fires on `uv build`.

Fails the build loudly if Node/npm are missing — see AGENTS.md rule 6
(no silent skips): a wheel without its frontend must never ship quietly.
"""

import subprocess
from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class FrontendBuildHook(BuildHookInterface):  # type: ignore[type-arg]
    PLUGIN_NAME = "custom"

    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        root = Path(self.root)
        script = root / "scripts" / "build_frontend.sh"
        if not script.is_file():
            raise FileNotFoundError(f"frontend build script missing: '{script}'")
        subprocess.run(["bash", str(script)], check=True, cwd=root)
