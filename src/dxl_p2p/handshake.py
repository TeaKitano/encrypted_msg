"""Length-prefixed public blobs exchanged by some other transport.

These bytes are public handshake material only. Secret keys never appear here.

Version 2 sends the 32-byte seed of the public parameter m instead of m
itself. That halves the initiator blob and, more importantly, stops either
side from choosing m. Blobs are handed to the user as base64 rather than
hex, which is another 25% off the copy-paste length.
"""

from __future__ import annotations

import base64
import binascii

from dxl_ke.params import DEFAULT_PARAMS, RLWEParams
from dxl_ke.xof import SEED_BYTES

MAGIC = b"DXLP"
VERSION = 2
ROLE_INITIATOR = 1
ROLE_RESPONDER = 2
HEADER_LEN = 6


class HandshakeError(ValueError):
    """Peer blob has the wrong magic, role, version, or length."""


def _header(role: int) -> bytes:
    return MAGIC + bytes((VERSION, role))


def _split_header(blob: bytes) -> tuple[int, int, bytes]:
    if len(blob) < HEADER_LEN:
        raise HandshakeError("handshake blob is too short")
    if blob[:4] != MAGIC:
        raise HandshakeError("not a DXL-P2P handshake blob")
    version = blob[4]
    role = blob[5]
    if version != VERSION:
        raise HandshakeError(
            f"unsupported version {version}; this build speaks version {VERSION}"
        )
    return version, role, blob[HEADER_LEN:]


def poly_size(params: RLWEParams = DEFAULT_PARAMS) -> int:
    return params.n * params.coeff_byte_len


def signal_size(params: RLWEParams = DEFAULT_PARAMS) -> int:
    return (params.n + 7) // 8


def initiator_public_size(params: RLWEParams = DEFAULT_PARAMS) -> int:
    return HEADER_LEN + SEED_BYTES + poly_size(params)


def responder_public_size(params: RLWEParams = DEFAULT_PARAMS) -> int:
    return HEADER_LEN + poly_size(params) + signal_size(params)


def pack_initiator_public(seed: bytes, p_a: bytes, params: RLWEParams = DEFAULT_PARAMS) -> bytes:
    if len(seed) != SEED_BYTES:
        raise HandshakeError(f"seed must be {SEED_BYTES} bytes")
    if len(p_a) != poly_size(params):
        raise HandshakeError("initiator public polynomial has the wrong length")
    return _header(ROLE_INITIATOR) + seed + p_a


def unpack_initiator_public(
    blob: bytes, params: RLWEParams = DEFAULT_PARAMS
) -> tuple[bytes, bytes]:
    _, role, body = _split_header(blob)
    if role != ROLE_INITIATOR:
        raise HandshakeError("expected an initiator public key")
    expected = SEED_BYTES + poly_size(params)
    if len(body) != expected:
        raise HandshakeError(f"initiator public key must be {HEADER_LEN + expected} bytes")
    return body[:SEED_BYTES], body[SEED_BYTES:]


def pack_responder_public(p_b_and_signal: bytes, params: RLWEParams = DEFAULT_PARAMS) -> bytes:
    expected = responder_public_size(params) - HEADER_LEN
    if len(p_b_and_signal) != expected:
        raise HandshakeError("responder public key has the wrong length")
    return _header(ROLE_RESPONDER) + p_b_and_signal


def unpack_responder_public(blob: bytes, params: RLWEParams = DEFAULT_PARAMS) -> bytes:
    _, role, body = _split_header(blob)
    if role != ROLE_RESPONDER:
        raise HandshakeError("expected a responder public key")
    expected = responder_public_size(params) - HEADER_LEN
    if len(body) != expected:
        raise HandshakeError(f"responder public key must be {HEADER_LEN + expected} bytes")
    return body


def encode_blob(blob: bytes) -> str:
    """Base64 text for the user to copy into whatever transport they use."""
    return base64.b64encode(blob).decode("ascii")


def _try_base64(text: str) -> bytes | None:
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None


def _try_hex(text: str) -> bytes | None:
    try:
        return bytes.fromhex(text)
    except ValueError:
        return None


def decode_blob(text: str) -> bytes:
    """Parse a pasted blob, tolerating whitespace and the older hex encoding.

    Hex digits are also valid base64 characters, so the encoding cannot be
    guessed from the alphabet alone. The magic prefix decides instead.
    """
    clean = "".join(text.split())
    if not clean:
        raise HandshakeError("no handshake blob was provided")
    for decoded in (_try_base64(clean), _try_hex(clean)):
        if decoded is not None and decoded[:4] == MAGIC:
            return decoded
    raise HandshakeError("this does not look like a DXL-P2P handshake blob")
