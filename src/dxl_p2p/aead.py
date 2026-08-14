"""AES-256-GCM using the 32-byte DXL shared key. Nonces are random per message."""

from __future__ import annotations

import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .memory import hold_secret

NONCE_LEN = 12
KEY_LEN = 32


class DecryptError(ValueError):
    """Ciphertext is truncated, corrupted, or was made under a different key."""


def encrypt(key: bytearray | bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    if len(key) != KEY_LEN:
        raise ValueError(f"shared key must be {KEY_LEN} bytes")
    nonce = hold_secret(secrets.token_bytes(NONCE_LEN))
    try:
        aes = AESGCM(bytes(key))
        body = aes.encrypt(bytes(nonce), plaintext, aad)
        return bytes(nonce) + body
    finally:
        nonce[:] = b"\x00" * NONCE_LEN


def decrypt(key: bytearray | bytes, blob: bytes, aad: bytes = b"") -> bytes:
    if len(key) != KEY_LEN:
        raise ValueError(f"shared key must be {KEY_LEN} bytes")
    if len(blob) < NONCE_LEN + 16:
        raise DecryptError("ciphertext is too short")
    nonce = blob[:NONCE_LEN]
    body = blob[NONCE_LEN:]
    try:
        return AESGCM(bytes(key)).decrypt(nonce, body, aad)
    except InvalidTag as exc:
        raise DecryptError("authentication failed") from exc
