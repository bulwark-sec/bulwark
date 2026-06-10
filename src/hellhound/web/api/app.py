"""FastAPI application factory for BULWARK's web backend."""

import asyncio
import os
import sys
import tempfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from importlib.metadata import version
from pathlib import Path

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse

from hellhound.web.api.engagement_manager import EngagementManager
from hellhound.web.api.event_bus import EventBus, EventBusPublisher
from hellhound.web.api.routes import (
    bench,
    engagements,
    graph,
    settings,
    uploads,
    util,
    vault,
)
from hellhound.web.api.settings_store import SettingsDecryptError, SettingsStore


def _xdg_data_home() -> Path:
    """User-writable data dir per the XDG Base Directory spec.

    Default `Path.cwd()` falls back to a read-only mount when hellhound
    runs as the Tauri sidecar inside an AppImage (CWD becomes
    `/tmp/.mount_xxx/usr`). XDG_DATA_HOME is always user-owned.
    """
    explicit = os.environ.get("XDG_DATA_HOME")
    if explicit:
        return Path(explicit) / "hellhound"
    return Path.home() / ".local" / "share" / "hellhound"


def _packaged_ui_dist() -> Path:
    """Resolve the frontend build output shipped inside the installed package.

    Vite builds `web/ui/` into `src/hellhound/web/static/`, which the wheel
    ships. Resolving relative to this module (not the cwd) lets `hellhound
    run` serve the UI from any directory — uvicorn calls `create_app()` as a
    factory with no arguments, so the default path is what production uses.
    """
    return Path(__file__).resolve().parent.parent / "static"


def create_app(
    *,
    uploads_dir: Path | None = None,
    engagements_dir: Path | None = None,
    engagement_manager: EngagementManager | None = None,
    bench_runs_dir: Path | None = None,
    ui_dist_dir: Path | None = None,
    settings_store: SettingsStore | None = None,
) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.publisher = EventBusPublisher(
            app.state.event_bus, asyncio.get_running_loop()
        )
        yield

    app = FastAPI(
        title="BULWARK",
        version=version("hellhound"),
        lifespan=lifespan,
    )
    # backlog=256 covers a full demo replay (~28 events) and a fair chunk
    # of a real engagement, so a browser WS that reconnects mid-run picks
    # up the events it missed during the gap instead of leaving the
    # timeline visually frozen.
    app.state.event_bus = EventBus(backlog=256)
    app.state.uploads_dir = uploads_dir or (
        Path(tempfile.gettempdir()) / "hellhound-uploads"
    )
    app.state.engagements_dir = engagements_dir or (_xdg_data_home() / "engagements")
    app.state.engagement_manager = engagement_manager or EngagementManager(
        engagements_dir=app.state.engagements_dir,
    )
    app.state.bench_runs_dir = bench_runs_dir or (_xdg_data_home() / "bench" / "runs")
    app.state.settings_store = settings_store or SettingsStore(
        _xdg_data_home() / "operators"
    )
    # Bridge stored API keys into the process env so engine-steps (which read
    # os.environ at call time) see them. Real env wins (overwrite=False), so an
    # explicit shell export still overrides. A corrupt blob must not brick the
    # app — warn loudly and continue keyless (no silent skip, Hard rule #6).
    try:
        app.state.settings_store.inject_into_env()
    except SettingsDecryptError:
        print(
            "[!] settings: stored API keys are unreadable (wrong key or "
            "corrupted file) — continuing without them",
            file=sys.stderr,
        )
    app.include_router(engagements.router)
    app.include_router(uploads.router)
    app.include_router(vault.router)
    app.include_router(bench.router)
    app.include_router(util.router)
    app.include_router(graph.router)
    app.include_router(settings.router)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": version("hellhound")}

    @app.websocket("/ws/events")
    async def ws_events(websocket: WebSocket) -> None:
        bus: EventBus = websocket.app.state.event_bus
        await websocket.accept()
        queue = await bus.subscribe()

        async def _watch_disconnect() -> None:
            # We never expect inbound messages, but parking on receive() lets
            # us notice a client that closes during an IDLE gap immediately,
            # instead of only when the next event fails to send. Without this
            # the subscriber (and its queue) lingered until the next publish.
            try:
                while True:
                    await websocket.receive()
            except WebSocketDisconnect:
                pass

        watcher = asyncio.create_task(_watch_disconnect())
        try:
            await websocket.send_json({"type": "subscribed"})
            while not watcher.done():
                get_task = asyncio.create_task(queue.get())
                done, _ = await asyncio.wait(
                    {get_task, watcher}, return_when=asyncio.FIRST_COMPLETED
                )
                if get_task in done:
                    await websocket.send_json(get_task.result())
                else:
                    # Disconnected — abandon the pending get and bail.
                    get_task.cancel()
                    break
        except (WebSocketDisconnect, RuntimeError, ConnectionError):
            # RuntimeError / ConnectionError surface when a half-open socket
            # fails on send — treat the same as a clean disconnect.
            pass
        finally:
            watcher.cancel()
            await bus.unsubscribe(queue)

    # SPA serving — register LAST so /api/* and /ws/* keep their precedence.
    # If the operator runs `hellhound run` without a built frontend, the
    # catch-all returns a helpful 404 message instead of FastAPI's default.
    resolved_ui = ui_dist_dir or _packaged_ui_dist()
    app.state.ui_dist_dir = resolved_ui

    @app.get("/{full_path:path}", include_in_schema=False)
    def spa_fallback(full_path: str) -> FileResponse:
        # Never gobble unmatched API/WS paths — return a real 404 so
        # malformed /api/* / /ws/* calls don't silently become an
        # index.html with HTTP 200.
        if (
            full_path == "api"
            or full_path.startswith("api/")
            or full_path == "ws"
            or full_path.startswith("ws/")
        ):
            raise HTTPException(status_code=404, detail="not found")
        if not resolved_ui.is_dir():
            raise HTTPException(
                status_code=404,
                detail=(
                    f"frontend not built — expected at {resolved_ui}. Run "
                    f"`scripts/build_frontend.sh` (or `cd web/ui && npm ci "
                    f"&& npm run build`). For live dev, run `npm run dev` "
                    f"on :5173 alongside this server."
                ),
            )
        candidate = (resolved_ui / full_path).resolve()
        if candidate.is_file() and candidate.is_relative_to(resolved_ui.resolve()):
            return FileResponse(candidate)
        return FileResponse(resolved_ui / "index.html")

    return app
