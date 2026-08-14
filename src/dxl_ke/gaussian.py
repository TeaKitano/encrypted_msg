"""Centered representatives and discrete Gaussian sampling on Z.

The paper (Section 2) uses the discrete Gaussian D_{Z, σ} with
ρ_σ(x) = exp(-π x² / σ²). Secrets are sampled from this distribution
(HNF-RLWE). Each ring element is n independent integer samples.
"""

from __future__ import annotations

import math
import secrets
from typing import Protocol

from .params import RLWEParams


class Entropy(Protocol):
    def randbelow(self, n: int) -> int: ...
    def randbits(self, k: int) -> int: ...


class SecretsEntropy:
    """Cryptographic randomness via the standard-library secrets module."""

    def randbelow(self, n: int) -> int:
        return secrets.randbelow(n)

    def randbits(self, k: int) -> int:
        return secrets.randbits(k)


class SequenceEntropy:
    """Deterministic entropy for tests. Not for production key exchange."""

    def __init__(self, seed: int = 0) -> None:
        import random

        self._rng = random.Random(seed)

    def randbelow(self, n: int) -> int:
        return self._rng.randrange(n)

    def randbits(self, k: int) -> int:
        return int(self._rng.getrandbits(k))


def centered(x: int, q: int) -> int:
    """Map x to the centered representative in [-(q-1)/2, (q-1)/2]."""
    r = x % q
    half = (q - 1) // 2
    if r > half:
        r -= q
    return r


def sample_discrete_gaussian(sigma: float, rng: Entropy, tail: float = 12.0) -> int:
    """Rejection sample one integer from D_{Z, σ} (paper Section 2).

    Candidates are drawn uniformly from [-⌈tail·σ⌉, ⌈tail·σ⌉] and accepted
    with probability ρ_σ(x) = exp(-π x² / σ²).
    """
    bound = max(1, math.ceil(tail * sigma))
    span = 2 * bound + 1
    denom = sigma * sigma
    while True:
        x = rng.randbelow(span) - bound
        accept = math.exp(-math.pi * x * x / denom)
        # Compare against a 53-bit uniform in [0, 1).
        u = rng.randbits(53) / float(1 << 53)
        if u < accept:
            return x


def sample_error_vector(params: RLWEParams, rng: Entropy) -> list[int]:
    """Sample n independent discrete Gaussians (coefficients of χ)."""
    return [sample_discrete_gaussian(params.sigma, rng) for _ in range(params.n)]


def sample_uniform_zq(params: RLWEParams, rng: Entropy) -> list[int]:
    """Sample n uniform coefficients in Z_q."""
    return [rng.randbelow(params.q) for _ in range(params.n)]
