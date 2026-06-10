"""Tests for the encrypted operator settings store."""
import os
from pathlib import Path

import pytest

from hellhound.web.api.settings_store import (
    KEY_REGISTRY,
    SettingsDecryptError,
    SettingsStore,
)


def _store(tmp_path: Path) -> SettingsStore:
    return SettingsStore(tmp_path / "operators")


def test_registry_envs_and_single_non_secret() -> None:
    envs = {s.env for s in KEY_REGISTRY}
    assert {"SHODAN_API_KEY", "ANTHROPIC_API_KEY", "DEHASHED_EMAIL"} <= envs
    assert {s.env for s in KEY_REGISTRY if not s.secret} == {"DEHASHED_EMAIL"}


def test_key_created_on_first_use_and_reused(tmp_path: Path) -> None:
    s = _store(tmp_path)
    s.save({"SHODAN_API_KEY": "abc123"})
    key_file = tmp_path / "operators" / "keys" / "settings.key"
    assert key_file.exists()
    key_bytes = key_file.read_bytes()
    s2 = _store(tmp_path)
    assert s2.load()["SHODAN_API_KEY"] == "abc123"
    assert key_file.read_bytes() == key_bytes  # not regenerated


def test_save_load_roundtrip(tmp_path: Path) -> None:
    s = _store(tmp_path)
    s.save({"SHODAN_API_KEY": "k1", "DEHASHED_EMAIL": "me@x.com"})
    loaded = _store(tmp_path).load()
    assert loaded["SHODAN_API_KEY"] == "k1"
    assert loaded["DEHASHED_EMAIL"] == "me@x.com"


def test_enc_file_has_no_plaintext(tmp_path: Path) -> None:
    _store(tmp_path).save({"SHODAN_API_KEY": "SUPERSECRETVALUE"})
    enc = (tmp_path / "operators" / "settings.enc").read_bytes()
    assert b"SUPERSECRETVALUE" not in enc


def test_empty_value_keeps_existing(tmp_path: Path) -> None:
    s = _store(tmp_path)
    s.save({"SHODAN_API_KEY": "keepme"})
    s.save({"SHODAN_API_KEY": ""})
    assert s.load()["SHODAN_API_KEY"] == "keepme"


def test_omitted_value_keeps_existing(tmp_path: Path) -> None:
    s = _store(tmp_path)
    s.save({"SHODAN_API_KEY": "a", "VIRUSTOTAL_API_KEY": "b"})
    s.save({"SHODAN_API_KEY": "a2"})
    loaded = s.load()
    assert loaded["SHODAN_API_KEY"] == "a2"
    assert loaded["VIRUSTOTAL_API_KEY"] == "b"


def test_non_empty_value_overwrites(tmp_path: Path) -> None:
    s = _store(tmp_path)
    s.save({"SHODAN_API_KEY": "old"})
    s.save({"SHODAN_API_KEY": "new"})
    assert s.load()["SHODAN_API_KEY"] == "new"


def test_unknown_env_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        _store(tmp_path).save({"NOT_A_REAL_KEY": "x"})


def test_masked_state_secret(tmp_path: Path) -> None:
    s = _store(tmp_path)
    s.save({"SHODAN_API_KEY": "abcd1234"})
    state = {d["env"]: d for d in s.masked_state()}
    shodan = state["SHODAN_API_KEY"]
    assert shodan["set"] is True
    assert shodan["secret"] is True
    assert isinstance(shodan["masked"], str)
    assert shodan["masked"].endswith("1234")
    assert "abcd" not in shodan["masked"]  # raw not leaked


def test_masked_state_non_secret_verbatim(tmp_path: Path) -> None:
    s = _store(tmp_path)
    s.save({"DEHASHED_EMAIL": "me@x.com"})
    state = {d["env"]: d for d in s.masked_state()}
    assert state["DEHASHED_EMAIL"]["masked"] == "me@x.com"


def test_masked_state_unset(tmp_path: Path) -> None:
    state = {d["env"]: d for d in _store(tmp_path).masked_state()}
    assert state["VIRUSTOTAL_API_KEY"]["set"] is False
    assert state["VIRUSTOTAL_API_KEY"]["masked"] == ""


def test_load_empty_when_no_file(tmp_path: Path) -> None:
    assert _store(tmp_path).load() == {}


def test_corrupt_blob_raises(tmp_path: Path) -> None:
    s = _store(tmp_path)
    s.save({"SHODAN_API_KEY": "x"})
    (tmp_path / "operators" / "settings.enc").write_bytes(b"!!!not ciphertext!!!")
    with pytest.raises(SettingsDecryptError):
        _store(tmp_path).load()


def test_inject_into_env_existing_wins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = _store(tmp_path)
    s.save({"SHODAN_API_KEY": "stored", "VIRUSTOTAL_API_KEY": "vt"})
    monkeypatch.setenv("SHODAN_API_KEY", "fromshell")
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    s.inject_into_env()
    assert os.environ["SHODAN_API_KEY"] == "fromshell"  # real env wins
    assert os.environ["VIRUSTOTAL_API_KEY"] == "vt"       # injected (was unset)


def test_inject_into_env_overwrite(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s = _store(tmp_path)
    s.save({"SHODAN_API_KEY": "stored"})
    monkeypatch.setenv("SHODAN_API_KEY", "fromshell")
    s.inject_into_env(overwrite=True)
    assert os.environ["SHODAN_API_KEY"] == "stored"


def test_chmod_never_raises(tmp_path: Path) -> None:
    # save triggers key creation + chmod; must not raise on any platform
    _store(tmp_path).save({"SHODAN_API_KEY": "x"})
