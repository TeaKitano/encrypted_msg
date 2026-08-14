"""P2P crypto layer: ephemeral DXL keys plus AES-256-GCM, memory only.

The network transport is out of scope. Hand `public_key` bytes to another
program, feed the peer's bytes back, then encrypt/decrypt in RAM.
"""

from .aead import DecryptError
from .handshake import HandshakeError, decode_blob, encode_blob
from .session import MemorySession, SessionError

__all__ = [
    "DecryptError",
    "HandshakeError",
    "MemorySession",
    "SessionError",
    "decode_blob",
    "encode_blob",
]

__version__ = "0.3.0"
