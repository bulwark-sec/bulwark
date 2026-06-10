"""Shared AES-GCM helpers — symmetric encryption of small blobs at rest.

Used by the encrypted audit log and the operator settings store. The wire
format is ``base64(nonce_12 || AESGCM.encrypt(plaintext))`` with a random
12-byte nonce per call. Keep this format stable: tests pin it and on-disk
data depends on it.
"""
import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_key() -> bytes:
    """Generate a fresh 256-bit key for AES-GCM."""
    return AESGCM.generate_key(bit_length=256)


def encrypt_bytes(key: bytes, plaintext: bytes) -> bytes:
    """Encrypt ``plaintext`` to ``base64(nonce_12 || ciphertext_with_tag)``."""
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, None)
    return base64.b64encode(nonce + ct)


def decrypt_bytes(key: bytes, encoded: bytes) -> bytes:
    """Inverse of :func:`encrypt_bytes`.

    Raises ``cryptography.exceptions.InvalidTag`` on a wrong key or tampered
    ciphertext.
    """
    blob = base64.b64decode(encoded)
    nonce, ct = blob[:12], blob[12:]
    return AESGCM(key).decrypt(nonce, ct, None)
