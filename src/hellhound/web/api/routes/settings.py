"""/api/settings — read + update the operator's encrypted API keys.

GET returns the key registry plus per-key state (masked — never the raw
secret). PUT merges the submitted values (empty field = keep existing),
re-encrypts to disk, and injects them into os.environ so the next
engine-step call sees them without a restart.
"""
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from hellhound.web.api.settings_store import SettingsStore

router = APIRouter(prefix="/api/settings", tags=["settings"])


class SettingsUpdate(BaseModel):
    values: dict[str, str]


@router.get("")
def get_settings(request: Request) -> dict[str, object]:
    store: SettingsStore = request.app.state.settings_store
    return {"keys": store.masked_state()}


@router.put("")
def put_settings(body: SettingsUpdate, request: Request) -> JSONResponse:
    store: SettingsStore = request.app.state.settings_store
    try:
        store.save(body.values)
    except ValueError as exc:
        return JSONResponse(
            status_code=422,
            content={"errors": [
                {"loc": ["values"], "msg": str(exc), "type": "value_error"},
            ]},
        )
    store.inject_into_env(overwrite=True)  # operator action wins immediately
    return JSONResponse(status_code=200, content={"keys": store.masked_state()})
