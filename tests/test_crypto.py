"""Tests for the shared AES-GCM crypto helpers."""
import base64

import pytest
from cryptography.exceptions import InvalidTag

from hellhound.crypto import decrypt_bytes, encrypt_bytes, generate_key


def test_generate_key_is_32_bytes() -> None:
    key = generate_key()
    assert isinstance(key, bytes)
    assert len(key) == 32


def test_roundtrip() -> None:
    key = generate_key()
    pt = b"shodan-key-12345"
    assert decrypt_bytes(key, encrypt_bytes(key, pt)) == pt


def test_roundtrip_empty_and_unicode() -> None:
    key = generate_key()
    for pt in (b"", "clé-éàü".encode()):
        assert decrypt_bytes(key, encrypt_bytes(key, pt)) == pt


def test_ciphertext_is_base64_and_hides_plaintext() -> None:
    key = generate_key()
    pt = b"SUPER-SECRET-VALUE"
    enc = encrypt_bytes(key, pt)
    base64.b64decode(enc)  # valid base64 (raises otherwise)
    assert pt not in enc
    assert b"SUPER-SECRET" not in base64.b64decode(enc)


def test_nonce_is_random_per_call() -> None:
    key = generate_key()
    pt = b"same plaintext"
    assert encrypt_bytes(key, pt) != encrypt_bytes(key, pt)


def test_wrong_key_raises_invalid_tag() -> None:
    enc = encrypt_bytes(generate_key(), b"data")
    with pytest.raises(InvalidTag):
        decrypt_bytes(generate_key(), enc)
