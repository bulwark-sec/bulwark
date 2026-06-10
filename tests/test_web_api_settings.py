"""Tests for the /api/settings routes + boot-time env injection."""
import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from hellhound.web.api.app import create_app
from hellhound.web.api.settings_store import KEY_REGISTRY, SettingsStore


@pytest.fixture(autouse=True)
def _clean_registry_env() -> Iterator[None]:
    """Isolate the registry env vars: clean slate per test, true original
    restored after (covers vars the routes inject directly into os.environ)."""
    saved = {s.env: os.environ.get(s.env) for s in KEY_REGISTRY}
    for s in KEY_REGISTRY:
        os.environ.pop(s.env, None)
    yield
    for env, val in saved.items():
        if val is None:
            os.environ.pop(env, None)
        else:
            os.environ[env] = val


def _client(tmp_path: Path) -> tuple[TestClient, SettingsStore]:
    store = SettingsStore(tmp_path / "operators")
    return TestClient(create_app(settings_store=store)), store


def test_get_lists_registry_all_unset(tmp_path: Path) -> None:
    client, _ = _client(tmp_path)
    r = client.get("/api/settings")
    assert r.status_code == 200
    keys = r.json()["keys"]
    envs = {k["env"] for k in keys}
    assert {"SHODAN_API_KEY", "ANTHROPIC_API_KEY", "DEHASHED_EMAIL"} <= envs
    assert all(k["set"] is False for k in keys)


def test_put_then_get_masks_and_hides_raw(tmp_path: Path) -> None:
    client, _ = _client(tmp_path)
    r = client.put("/api/settings", json={"values": {"HIBP_API_KEY": "secret1234"}})
    assert r.status_code == 200
    assert "secret1234" not in r.text  # raw never returned
    keys = {k["env"]: k for k in r.json()["keys"]}
    assert keys["HIBP_API_KEY"]["set"] is True
    assert keys["HIBP_API_KEY"]["masked"].endswith("1234")
    keys2 = {k["env"]: k for k in client.get("/api/settings").json()["keys"]}
    assert keys2["HIBP_API_KEY"]["set"] is True  # persisted


def test_put_injects_into_environ(tmp_path: Path) -> None:
    client, _ = _client(tmp_path)
    client.put("/api/settings", json={"values": {"SHODAN_API_KEY": "live-shodan"}})
    assert os.environ["SHODAN_API_KEY"] == "live-shodan"


def test_put_empty_keeps_existing(tmp_path: Path) -> None:
    client, store = _client(tmp_path)
    client.put("/api/settings", json={"values": {"SHODAN_API_KEY": "keep"}})
    client.put("/api/settings", json={"values": {"SHODAN_API_KEY": ""}})
    assert store.load()["SHODAN_API_KEY"] == "keep"


def test_put_unknown_env_422(tmp_path: Path) -> None:
    client, _ = _client(tmp_path)
    r = client.put("/api/settings", json={"values": {"BOGUS_KEY": "x"}})
    assert r.status_code == 422
    assert "errors" in r.json()


def test_boot_injects_stored_when_env_unset(tmp_path: Path) -> None:
    store = SettingsStore(tmp_path / "operators")
    store.save({"VIRUSTOTAL_API_KEY": "vt-stored"})
    create_app(settings_store=store)  # boot injects (env was cleaned by fixture)
    assert os.environ["VIRUSTOTAL_API_KEY"] == "vt-stored"


def test_boot_does_not_clobber_real_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = SettingsStore(tmp_path / "operators")
    store.save({"VIRUSTOTAL_API_KEY": "vt-stored"})
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "from-shell")
    create_app(settings_store=store)
    assert os.environ["VIRUSTOTAL_API_KEY"] == "from-shell"  # real env wins


def test_boot_with_corrupt_blob_does_not_crash(tmp_path: Path) -> None:
    store = SettingsStore(tmp_path / "operators")
    store.save({"SHODAN_API_KEY": "x"})
    (tmp_path / "operators" / "settings.enc").write_bytes(b"!!!corrupt!!!")
    client = TestClient(create_app(settings_store=store))  # must not raise
    keys = {k["env"]: k for k in client.get("/api/settings").json()["keys"]}
    assert all(k["set"] is False for k in keys.values())
