"""Session-key derivation from the raw reconciliation bits.

The extractor emits one bit per coefficient. Those bits are close to
uniform but not uniform: the signal σ is public and correlates with them,
and the count depends on the ring degree. Feeding them straight into
AES-256 would both assume more entropy than is proven and, at n = 1024,
hand over 128 bytes where 32 are wanted.

HKDF-SHA256 fixes the length and, because the whole handshake transcript
goes in as ``info``, binds the key to the exact bytes both peers saw. Two
peers that somehow processed different transcripts end up with unrelated
keys instead of a silently shared one.

This is key derivation, not authentication: it does not tell you *who* is
on the other end.
"""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .params import SESSION_KEY_BYTES

KDF_SALT = b"DXL-P2P v2 session key"


def derive_session_key(
    raw_bits: bytes,
    transcript: bytes,
    length: int = SESSION_KEY_BYTES,
) -> bytes:
    """HKDF-SHA256(ikm = raw extractor bits, salt = KDF_SALT, info = H(transcript)).

    The transcript is hashed down to 32 bytes before it becomes ``info``.
    A handshake transcript runs to several kilobytes and some HKDF
    implementations, Node's Web Crypto among them, cap ``info`` at 1 KiB.
    """
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=KDF_SALT,
        info=hashlib.sha256(transcript).digest(),
    ).derive(raw_bits)
