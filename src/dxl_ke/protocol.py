"""Two-party RLWE key exchange from Ding, Xie, Lin (ePrint 2012/688, §4.1).

Protocol (public parameter m ∈ R_q, expanded from a 32-byte seed):

    Alice:  sA, eA ← χ
            pA = m · sA + 2 eA
            send (seed, pA)

    Bob:    sB, eB, e'B ← χ
            KB = pA · sB + 2 e'B
            σ ← S(KB)
            pB = m · sB + 2 eB
            SKB = E(KB, σ)
            send (pB, σ)

    Alice:  e'A ← χ
            KA = sA · pB + 2 e'A
            SKA = E(KA, σ)

The n reconciliation bits are not used as a key directly; both sides run
them through HKDF together with the handshake transcript (see kdf.py).

The paper proves passive security only. Nothing here authenticates the
peer, so an active attacker who can rewrite the handshake bytes still wins.
"""

from __future__ import annotations

from dataclasses import dataclass

from .extractor import (
    bits_to_bytes,
    extract_key_bits,
    generate_signal,
    pack_poly,
    pack_signal,
    unpack_poly,
    unpack_signal,
)
from .gaussian import Entropy, SecretsEntropy, centered
from .kdf import derive_session_key
from .params import DEFAULT_PARAMS, RLWEParams
from .ring import Poly, error_poly
from .xof import SEED_BYTES, expand_public_param

TRANSCRIPT_LABEL = b"DXL-P2P v2 transcript"


class ProtocolError(ValueError):
    """A peer polynomial failed its sanity check."""


def _plus_twice(left: Poly, err: Poly) -> Poly:
    return left + err.times_const(2)


def check_peer_poly(poly: Poly, params: RLWEParams) -> None:
    """Reject peer polynomials that are implausibly close to zero.

    An honest pA or pB is masked by m · s and looks uniform, so about a
    quarter of its centered coefficients fall within ±q/8. A degenerate
    value such as pA = 0 drives every derived bit to a constant, which is
    exactly what an attacker sending an all-zero blob wants. Requiring
    fewer than half the coefficients to be that small costs nothing and
    catches the degenerate cases along with corrupted transfers.

    This is a sanity check, not authentication.
    """
    threshold = params.q // 8
    small = sum(1 for c in poly.coeffs if abs(centered(c, params.q)) <= threshold)
    if small > poly.n // 2:
        raise ProtocolError(
            "peer polynomial is implausibly small; refusing to derive a key from it"
        )


def _transcript(seed: bytes, p_a: bytes, p_b: bytes, signal: bytes) -> bytes:
    return TRANSCRIPT_LABEL + seed + p_a + p_b + signal


@dataclass(frozen=True, slots=True)
class PublicParam:
    """The public ring element m ∈ R_q plus the seed it was expanded from."""

    seed: bytes
    poly: Poly
    params: RLWEParams = DEFAULT_PARAMS

    def dumps(self) -> bytes:
        return self.seed

    @classmethod
    def loads(cls, seed: bytes, params: RLWEParams = DEFAULT_PARAMS) -> "PublicParam":
        return cls(seed, expand_public_param(seed, params), params)


def generate_public_param(
    params: RLWEParams = DEFAULT_PARAMS,
    rng: Entropy | None = None,
) -> PublicParam:
    """Pick a fresh seed and expand it into m ∈ R_q."""
    rng = rng or SecretsEntropy()
    seed = rng.randbits(8 * SEED_BYTES).to_bytes(SEED_BYTES, "big")
    return PublicParam.loads(seed, params)


@dataclass
class Initiator:
    """Alice: sends (seed, pA), later receives (pB, σ) and derives the key."""

    params: RLWEParams
    seed: bytes
    m: Poly
    s_a: Poly
    p_a: Poly
    rng: Entropy

    def public_bytes(self) -> bytes:
        return pack_poly(self.p_a, self.params)

    def finish(self, responder_message: bytes) -> bytes:
        width = self.params.n * self.params.coeff_byte_len
        sig_len = (self.params.n + 7) // 8
        expected = width + sig_len
        if len(responder_message) != expected:
            raise ValueError(
                f"responder message must be {expected} bytes, got {len(responder_message)}"
            )
        p_b_bytes = responder_message[:width]
        signal_bytes = responder_message[width:]
        p_b = unpack_poly(p_b_bytes, self.params)
        check_peer_poly(p_b, self.params)
        signal = unpack_signal(signal_bytes, self.params.n)
        e_prime_a = error_poly(self.params, self.rng)
        k_a = _plus_twice(self.s_a * p_b, e_prime_a)
        raw = bits_to_bytes(extract_key_bits(k_a, signal))
        transcript = _transcript(self.seed, self.public_bytes(), p_b_bytes, signal_bytes)
        return derive_session_key(raw, transcript)


def start_initiator(
    public: PublicParam,
    rng: Entropy | None = None,
) -> Initiator:
    """Alice's first move: sample secrets and compute pA."""
    rng = rng or SecretsEntropy()
    params = public.params
    s_a = error_poly(params, rng)
    e_a = error_poly(params, rng)
    p_a = _plus_twice(public.poly * s_a, e_a)
    return Initiator(
        params=params,
        seed=public.seed,
        m=public.poly,
        s_a=s_a,
        p_a=p_a,
        rng=rng,
    )


def respond(
    public: PublicParam,
    initiator_message: bytes,
    rng: Entropy | None = None,
) -> tuple[bytes, bytes]:
    """Bob: consume pA, return ((pB || σ), session_key)."""
    rng = rng or SecretsEntropy()
    params = public.params
    p_a = unpack_poly(initiator_message, params)
    check_peer_poly(p_a, params)
    s_b = error_poly(params, rng)
    e_b = error_poly(params, rng)
    e_prime_b = error_poly(params, rng)
    k_b = _plus_twice(p_a * s_b, e_prime_b)
    signal = generate_signal(k_b, rng)
    p_b = _plus_twice(public.poly * s_b, e_b)
    raw = bits_to_bytes(extract_key_bits(k_b, signal))
    p_b_bytes = pack_poly(p_b, params)
    signal_bytes = pack_signal(signal)
    transcript = _transcript(public.seed, initiator_message, p_b_bytes, signal_bytes)
    return p_b_bytes + signal_bytes, derive_session_key(raw, transcript)


def key_exchange(
    params: RLWEParams = DEFAULT_PARAMS,
    rng: Entropy | None = None,
) -> tuple[bytes, bytes, PublicParam]:
    """Run both roles locally and return (key_alice, key_bob, public m)."""
    rng = rng or SecretsEntropy()
    public = generate_public_param(params, rng)
    alice = start_initiator(public, rng)
    bob_msg, key_bob = respond(public, alice.public_bytes(), rng)
    key_alice = alice.finish(bob_msg)
    return key_alice, key_bob, public
