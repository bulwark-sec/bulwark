"""Engagement routes: validate scope config from a form-answers dict.

Currently W3 is validation-only — the route runs `build_scope_config` and
echoes the canonicalized `ScopeConfig` back, or surfaces validation
errors. Actual engagement start (vault dir creation, sandbox spin-up,
agent loop launch) lands in a later task.
"""

import json
import os
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from hellhound.config_builder import build_scope_config
from hellhound.engagement import env_var_for_provider
from hellhound.web.api.engagement_manager import (
    EngagementManager,
    EngagementSpawnRequest,
    Publisher,
)

router = APIRouter(prefix="/api/engagements", tags=["engagements"])

_SPAWN_REQUIRED = ("provider", "operator_task")
# `api_key` is INTENTIONALLY not required here: the Claude provider
# accepts a blank key when ~/.claude/.credentials.json is present
# (subscription OAuth path). For other providers, build_llm_client
# raises a clear error which surfaces as engagement.failed in the UI.


def _missing_field_response(field: str) -> JSONResponse:
    return JSONResponse(
        status_code=422,
        content={
            "errors": [
                {"loc": [field], "msg": "field required", "type": "missing"}
            ]
        },
    )


def _validation_error_response(exc: ValidationError) -> JSONResponse:
    errors = json.loads(exc.json(include_url=False, include_input=False))
    return JSONResponse(status_code=422, content={"errors": errors})


@router.post("")
def create_engagement(payload: dict[str, Any]) -> JSONResponse:
    try:
        config = build_scope_config(payload)
    except KeyError as exc:
        return _missing_field_response(exc.args[0] if exc.args else "unknown")
    except ValidationError as exc:
        return _validation_error_response(exc)
    return JSONResponse(status_code=200, content=config.model_dump(mode="json"))


@router.get("/{engagement_id}/status")
def get_engagement_status(
    engagement_id: str, request: Request
) -> JSONResponse:
    manager: EngagementManager = request.app.state.engagement_manager
    status = manager.get_status(engagement_id)
    if status is None:
        return JSONResponse(status_code=404, content={"detail": "not found"})
    return JSONResponse(status_code=200, content=status)


def _control_response(
    manager: EngagementManager,
    engagement_id: str,
    action: str,
) -> JSONResponse:
    """Shared route helper for /stop, /pause, /resume.

    Looks up the engagement, invokes the matching method on its loop,
    returns 200 with a confirmation payload OR 404 / 409 with a clear
    error. The action's effect is COOPERATIVE — the loop won't react
    until its next top-of-iteration check (up to ~30s in production
    for a real LLM step). The HTTP response means the flag was set,
    not that the loop has yet seen it."""
    running = manager.get(engagement_id)
    if running is None:
        return JSONResponse(status_code=404, content={"detail": "not found"})
    if running.bundle is None:
        # Demo engagements + engagements still in starting/build state
        # have no AgentLoop yet. Pause/stop have nothing to act on.
        return JSONResponse(
            status_code=409,
            content={"detail": f"engagement not yet running (state={running.state})"},
        )
    loop = running.bundle.loop
    if action == "stop":
        loop.request_stop()
    elif action == "pause":
        loop.request_pause()
    elif action == "resume":
        loop.resume()
    else:
        return JSONResponse(status_code=400, content={"detail": f"unknown action {action!r}"})
    return JSONResponse(
        status_code=200,
        content={
            "engagement_id": engagement_id,
            "action": action,
            # Snapshot the flag state so the UI knows what's pending —
            # is_paused / is_stop_requested are properties on the loop.
            "is_paused": loop.is_paused,
            "is_stop_requested": loop.is_stop_requested,
        },
    )


@router.post("/{engagement_id}/stop")
def stop_engagement(
    engagement_id: str, request: Request,
) -> JSONResponse:
    manager: EngagementManager = request.app.state.engagement_manager
    return _control_response(manager, engagement_id, "stop")


@router.post("/{engagement_id}/pause")
def pause_engagement(
    engagement_id: str, request: Request,
) -> JSONResponse:
    manager: EngagementManager = request.app.state.engagement_manager
    return _control_response(manager, engagement_id, "pause")


@router.post("/{engagement_id}/resume")
def resume_engagement(
    engagement_id: str, request: Request,
) -> JSONResponse:
    manager: EngagementManager = request.app.state.engagement_manager
    return _control_response(manager, engagement_id, "resume")


@router.post("/demo")
def start_demo_engagement(request: Request) -> JSONResponse:
    """Spawn a scripted demo engagement — no Docker, no LLM, no scope.

    Lets an evaluator (or the operator iterating on UI) see /run + /vault
    populate with realistic events + findings without paying for a real
    run. Returns the same 202 payload shape as POST /start so the
    frontend can reuse its routing.
    """
    manager: EngagementManager = request.app.state.engagement_manager
    publisher: Publisher = request.app.state.publisher
    engagement_id = manager.start_demo(publisher=publisher)
    return JSONResponse(
        status_code=202,
        content={
            "engagement_id": engagement_id,
            "engagements_dir": str(manager.engagements_dir),
        },
    )


@router.post("/start")
def start_engagement(payload: dict[str, Any], request: Request) -> JSONResponse:
    try:
        cfg = build_scope_config(payload)
    except KeyError as exc:
        return _missing_field_response(exc.args[0] if exc.args else "unknown")
    except ValidationError as exc:
        return _validation_error_response(exc)

    for field in _SPAWN_REQUIRED:
        if not payload.get(field):
            return _missing_field_response(field)

    provider = payload["provider"]
    api_key = str(payload.get("api_key") or "")
    if not api_key:
        # Fall back to a key saved on the Settings page (the store injects it
        # into os.environ at boot / on save) so the operator doesn't re-enter
        # it every run. claude-code has no key env var (OAuth) →
        # env_var_for_provider raises, leaving the key blank for that path.
        try:
            api_key = os.environ.get(env_var_for_provider(provider), "")
        except KeyError:
            api_key = ""

    spawn = EngagementSpawnRequest(
        cfg=cfg,
        provider=provider,
        api_key=api_key,
        operator_task=payload["operator_task"],
        model=payload.get("model"),
        thinking=payload.get("thinking"),
        max_steps=int(payload.get("max_steps", 30)),
    )

    manager: EngagementManager = request.app.state.engagement_manager
    publisher: Publisher = request.app.state.publisher
    engagement_id = manager.start(spawn, publisher=publisher)
    return JSONResponse(
        status_code=202,
        content={
            "engagement_id": engagement_id,
            "engagements_dir": str(manager.engagements_dir),
        },
    )
