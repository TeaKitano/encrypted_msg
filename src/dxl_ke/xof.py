"""Deterministic expansion of the public ring element m from a 32-byte seed.

The paper treats m ∈ R_q as a fixed public parameter. Letting one party
choose it freely is a real weakness: m = 0 collapses every derived key to a
constant. Here the initiator only picks a seed, and both sides expand the
same m from it, so no chosen value of m is reachable.

The stream is HMAC-SHA256 in counter mode rather than SHAKE, because the Web
Crypto API in the browser has no SHAKE but does have HMAC. Both
implementations must produce identical bytes, so the construction is spelled
out here:

    block(i) = HMAC-SHA256(key = seed, msg = LABEL || uint32_be(i))
    stream   = block(0) || block(1) || ...

Coefficients are rejection sampled from the stream: take
``ceil(bit_len/8)`` bytes little-endian, mask to ``bit_len`` bits, accept if
the value is below q.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Iterator

from .params import RLWEParams
from .ring import Poly

SEED_BYTES = 32
PUBLIC_PARAM_LABEL = b"DXL-P2P v2 public param m"


def seed_stream(seed: bytes, label: bytes) -> Iterator[int]:
    """Yield the bytes of the counter-mode HMAC-SHA256 stream, forever."""
    if len(seed) != SEED_BYTES:
        raise ValueError(f"seed must be {SEED_BYTES} bytes, got {len(seed)}")
    counter = 0
    while True:
        block = hmac.new(
            seed, label + counter.to_bytes(4, "big"), hashlib.sha256
        ).digest()
        yield from block
        counter += 1


def expand_public_param(seed: bytes, params: RLWEParams) -> Poly:
    """Derive m ∈ R_q from the seed. Deterministic and identical in JS."""
    width = (params.coeff_bit_len + 7) // 8
    mask = (1 << params.coeff_bit_len) - 1
    stream = seed_stream(seed, PUBLIC_PARAM_LABEL)
    coeffs: list[int] = []
    while len(coeffs) < params.n:
        value = 0
        for shift in range(width):
            value |= next(stream) << (8 * shift)
        value &= mask
        if value < params.q:
            coeffs.append(value)
    return Poly.from_ints(coeffs, params.q)
