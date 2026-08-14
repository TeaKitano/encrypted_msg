"""In-memory helpers. Secrets are held in bytearrays so they can be overwritten."""

from __future__ import annotations

import secrets


def wipe_bytearray(buf: bytearray | None) -> None:
    """Overwrite a buffer with random bytes, then zeros. Best-effort in CPython."""
    if buf is None:
        return
    n = len(buf)
    if n == 0:
        return
    buf[:] = secrets.token_bytes(n)
    buf[:] = b"\x00" * n


def hold_secret(raw: bytes) -> bytearray:
    """Copy secret material into a mutable buffer that can later be wiped."""
    return bytearray(raw)
