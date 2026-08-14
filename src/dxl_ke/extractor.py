"""Robust extractor and signal functions from Section 2.1.

For odd q > 8:

    σ0(x) = 0  if x ∈ [-⌊q/4⌋, ⌊q/4⌋], else 1
    σ1(x) = 0  if x ∈ [-⌊q/4⌋+1, ⌊q/4⌋+1], else 1

    S(y) = σ_b(y)  for a fresh random bit b
    E(x, σ) = (x + σ · (q-1)/2  mod q) mod 2

In the ring setting (Section 4) these maps act coefficient-wise. The
random bit b is chosen once and reused for every coefficient.
"""

from __future__ import annotations

from .gaussian import Entropy, centered
from .params import RLWEParams
from .ring import Poly


def sigma0(x: int, q: int) -> int:
    t = q // 4
    c = centered(x, q)
    return 0 if -t <= c <= t else 1


def sigma1(x: int, q: int) -> int:
    t = q // 4
    c = centered(x, q)
    return 0 if (-t + 1) <= c <= (t + 1) else 1


def signal_bit(x: int, q: int, b: int) -> int:
    if b not in (0, 1):
        raise ValueError("b must be 0 or 1")
    return sigma0(x, q) if b == 0 else sigma1(x, q)


def extract_bit(x: int, sigma: int, q: int) -> int:
    """E(x, σ) = (x + σ · (q-1)/2  mod q) mod 2.

    ``mod q`` uses the centered representative in [-(q-1)/2, (q-1)/2],
    matching Lemma 2 (the proof takes absolute values after reduction).
    ``mod 2`` is therefore the parity of that centered integer.
    """
    if sigma not in (0, 1):
        raise ValueError("sigma must be 0 or 1")
    shifted = x + sigma * ((q - 1) // 2)
    return centered(shifted, q) % 2


def generate_signal(poly: Poly, rng: Entropy) -> tuple[int, ...]:
    """S(a) = σ_b(a) with one random b for the whole ring element."""
    b = rng.randbits(1) & 1
    q = poly.q
    return tuple(signal_bit(c, q, b) for c in poly.coeffs)


def extract_key_bits(poly: Poly, signal: tuple[int, ...] | list[int]) -> tuple[int, ...]:
    if len(signal) != poly.n:
        raise ValueError("signal length must equal the ring degree")
    q = poly.q
    return tuple(extract_bit(c, s, q) for c, s in zip(poly.coeffs, signal))


def bits_to_bytes(bits: tuple[int, ...] | list[int]) -> bytes:
    if len(bits) % 8 != 0:
        raise ValueError("bit length must be a multiple of 8")
    out = bytearray(len(bits) // 8)
    for i, bit in enumerate(bits):
        if bit not in (0, 1):
            raise ValueError("bits must be 0 or 1")
        if bit:
            out[i // 8] |= 1 << (i % 8)
    return bytes(out)


def pack_signal(signal: tuple[int, ...] | list[int]) -> bytes:
    return bits_to_bytes(signal)


def unpack_signal(data: bytes, n: int) -> tuple[int, ...]:
    if len(data) * 8 < n:
        raise ValueError("signal encoding is too short")
    bits = []
    for i in range(n):
        bits.append((data[i // 8] >> (i % 8)) & 1)
    return tuple(bits)


def pack_poly(poly: Poly, params: RLWEParams) -> bytes:
    return poly.to_bytes(params.coeff_byte_len)


def unpack_poly(data: bytes, params: RLWEParams) -> Poly:
    return Poly.from_bytes(data, params.n, params.q, params.coeff_byte_len)
