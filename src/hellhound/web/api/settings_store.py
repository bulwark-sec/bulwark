"""Encrypted operator settings store — API keys saved once, at rest.

A single local operator (the app runs on 127.0.0.1) enters API keys in the
Settings page; they're persisted AES-GCM-encrypted and reloaded at boot,
then injected into ``os.environ`` so the engine-steps (which read env vars
at call time) pick them up with no other change.

Layout under ``<base_dir>`` (== ``_xdg_data_home()/operators``):
- ``keys/settings.key`` — random 32-byte AES-GCM key, ``chmod 0o600``,
  created on first use.
- ``settings.enc`` — ``base64(nonce || AESGCM(json{ENV: value}))``,
  rewritten in full on every save.

Threat model: the key sits next to the ciphertext, so this protects only
against the ``.enc`` being copied/backed-up alone (without its sibling
key) — the right ceiling for a local app whose trust boundary is the OS
account, same posture as ``~/.aws/credentials``.
"""
import contextlib
import json
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag

from hellhound.crypto import decrypt_bytes, encrypt_bytes, generate_key


class SettingsDecryptError(Exception):
    """The settings blob could not be decrypted (wrong key / corrupted file)."""


@dataclass(frozen=True)
class KeySpec:
    """One operator-configurable secret/identifier the Settings page exposes."""

    env: str
    label: str
    group: str
    secret: bool


# Single source of truth — drives backend validation, env injection, masking,
# and the frontend (the GET returns this registry + state; React renders it).
# Adding a key later = one entry here, zero other edits.
KEY_REGISTRY: tuple[KeySpec, ...] = (
    KeySpec("SHODAN_API_KEY", "Shodan API key", "Recon", True),
    KeySpec("CENSYS_API_ID", "Censys API ID", "Recon", True),
    KeySpec("CENSYS_API_SECRET", "Censys API secret", "Recon", True),
    KeySpec("SECURITYTRAILS_API_KEY", "SecurityTrails API key", "Recon", True),
    KeySpec("VIRUSTOTAL_API_KEY", "VirusTotal API key", "Recon", True),
    KeySpec("HIBP_API_KEY", "Have I Been Pwned API key", "OSINT", True),
    KeySpec("DEHASHED_API_KEY", "DeHashed API key", "OSINT", True),
    KeySpec("DEHASHED_EMAIL", "DeHashed account email", "OSINT", False),
    KeySpec("ANTHROPIC_API_KEY", "Anthropic (Claude) API key", "LLM", True),
    KeySpec("KIMI_API_KEY", "Kimi / Moonshot API key", "LLM", True),
    KeySpec("DEEPSEEK_API_KEY", "DeepSeek API key", "LLM", True),
    KeySpec("GLM_API_KEY", "GLM / Zhipu API key", "LLM", True),
)

_REGISTRY_ENVS = frozenset(spec.env for spec in KEY_REGISTRY)


def _mask(value: str, secret: bool) -> str:
    """Render a value for display: never the raw secret."""
    if not value:
        return ""
    if not secret:
        return value  # identifiers (e.g. DEHASHED_EMAIL) are shown verbatim
    return "••••" + value[-4:]


class SettingsStore:
    """Reads/writes the encrypted operator settings blob."""

    def __init__(self, base_dir: Path) -> None:
        self.base_dir = base_dir
        self._key_path = base_dir / "keys" / "settings.key"
        self._enc_path = base_dir / "settings.enc"

    # --- key management ------------------------------------------------

    @staticmethod
    def _chmod_600(path: Path) -> None:
        # best-effort: NTFS ignores POSIX mode bits (Windows native)
        with contextlib.suppress(OSError, NotImplementedError):
            path.chmod(0o600)

    def _load_or_create_key(self) -> bytes:
        if self._key_path.exists():
            return self._key_path.read_bytes()
        self._key_path.parent.mkdir(parents=True, exist_ok=True)
        key = generate_key()
        self._key_path.write_bytes(key)
        self._chmod_600(self._key_path)
        return key

    # --- read ----------------------------------------------------------

    def load(self) -> dict[str, str]:
        """Return the stored ``{ENV: value}`` map. ``{}`` if nothing saved yet.

        Raises :class:`SettingsDecryptError` if the blob exists but cannot be
        decrypted/parsed (wrong key or corruption).
        """
        if not self._enc_path.exists():
            return {}
        key = self._load_or_create_key()
        try:
            raw = decrypt_bytes(key, self._enc_path.read_bytes())
            data = json.loads(raw)
        except (InvalidTag, ValueError) as exc:
            raise SettingsDecryptError(
                f"cannot decrypt settings at '{self._enc_path}': "
                "wrong key or corrupted file"
            ) from exc
        if not isinstance(data, dict):
            raise SettingsDecryptError(
                f"settings at '{self._enc_path}' is not a JSON object"
            )
        return {str(k): str(v) for k, v in data.items()}

    def masked_state(self) -> list[dict[str, str | bool]]:
        """One row per registry key with display state — never raw secrets.

        Degrades to all-unset if the blob is unreadable (boot already warned).
        """
        try:
            stored = self.load()
        except SettingsDecryptError:
            stored = {}
        rows: list[dict[str, str | bool]] = []
        for spec in KEY_REGISTRY:
            value = stored.get(spec.env, "")
            rows.append({
                "env": spec.env,
                "label": spec.label,
                "group": spec.group,
                "secret": spec.secret,
                "set": bool(value),
                "masked": _mask(value, spec.secret),
            })
        return rows

    # --- write ---------------------------------------------------------

    def save(self, values: dict[str, str]) -> None:
        """Merge ``values`` into the stored settings and re-encrypt.

        - unknown env name → ``ValueError`` (the registry is the allow-list)
        - empty / whitespace value → keep the existing value (a blank field
          in the UI must not wipe a stored secret)
        - non-empty value → replace
        """
        unknown = sorted(env for env in values if env not in _REGISTRY_ENVS)
        if unknown:
            raise ValueError(f"unknown setting key(s): {', '.join(unknown)}")
        try:
            current = self.load()
        except SettingsDecryptError:
            current = {}  # unreadable existing file → operator is overwriting it
        for env, value in values.items():
            if value.strip() == "":
                continue  # empty = keep existing
            current[env] = value
        key = self._load_or_create_key()
        self._enc_path.parent.mkdir(parents=True, exist_ok=True)
        payload = encrypt_bytes(key, json.dumps(current).encode())
        tmp = self._enc_path.with_name(self._enc_path.name + ".tmp")
        tmp.write_bytes(payload)
        self._chmod_600(tmp)
        os.replace(tmp, self._enc_path)  # atomic swap

    # --- env bridge ----------------------------------------------------

    def inject_into_env(self, *, overwrite: bool = False) -> None:
        """Copy stored values into ``os.environ`` so engine-steps see them.

        ``overwrite=False`` (boot): a value already present in the real
        environment wins — an explicit shell export still overrides the
        stored one. ``overwrite=True`` (after a save): the stored value wins.
        Raises :class:`SettingsDecryptError` if the blob is unreadable; the
        boot caller catches it.
        """
        stored = self.load()
        for spec in KEY_REGISTRY:
            value = stored.get(spec.env, "")
            if not value:
                continue
            if overwrite or not os.environ.get(spec.env):
                os.environ[spec.env] = value
