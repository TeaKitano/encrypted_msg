"""Key exchange from Ding, Xie, Lin — IACR ePrint 2012/688.

The default scheme is the Ring-LWE protocol of Section 4 at n = 1024,
q = 2101249, σ = 8, which primal uSVP puts at roughly 184 bits classical.
The n reconciliation bits are run through HKDF to produce a 32-byte
session key bound to the handshake transcript.

Only passive security is claimed in the paper, and nothing here
authenticates the peer. Do not use this as a standalone authenticated
key-exchange in a hostile network.
"""

from .extractor import bits_to_bytes, extract_bit, extract_key_bits, signal_bit
from .gaussian import SequenceEntropy, SecretsEntropy
from .kdf import derive_session_key
from .params import DEFAULT_PARAMS, DXL256, DXL1024, SESSION_KEY_BYTES, RLWEParams
from .protocol import (
    Initiator,
    ProtocolError,
    PublicParam,
    check_peer_poly,
    generate_public_param,
    key_exchange,
    respond,
    start_initiator,
)
from .ring import Poly
from .xof import SEED_BYTES, expand_public_param

__all__ = [
    "DEFAULT_PARAMS",
    "DXL256",
    "DXL1024",
    "Initiator",
    "Poly",
    "ProtocolError",
    "PublicParam",
    "RLWEParams",
    "SEED_BYTES",
    "SESSION_KEY_BYTES",
    "SecretsEntropy",
    "SequenceEntropy",
    "bits_to_bytes",
    "check_peer_poly",
    "derive_session_key",
    "expand_public_param",
    "extract_bit",
    "extract_key_bits",
    "generate_public_param",
    "key_exchange",
    "respond",
    "signal_bit",
    "start_initiator",
]

__version__ = "0.3.0"
