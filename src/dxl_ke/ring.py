"""Arithmetic in R_q = Z_q[x] / (x^n + 1).

This is the cyclotomic ring used by the RLWE protocol in Section 4.
"""

from __future__ import annotations

from dataclasses import dataclass

from .params import RLWEParams


def _reduce_coeff(x: int, q: int) -> int:
    r = x % q
    return r if r >= 0 else r + q


@dataclass(frozen=True, slots=True)
class Poly:
    """Degree < n polynomial with coefficients in Z_q."""

    coeffs: tuple[int, ...]
    q: int

    def __post_init__(self) -> None:
        if not self.coeffs:
            raise ValueError("polynomial must have at least one coefficient")
        object.__setattr__(
            self,
            "coeffs",
            tuple(_reduce_coeff(c, self.q) for c in self.coeffs),
        )

    @property
    def n(self) -> int:
        return len(self.coeffs)

    @classmethod
    def from_ints(cls, coeffs: list[int] | tuple[int, ...], q: int) -> "Poly":
        return cls(tuple(coeffs), q)

    @classmethod
    def zero(cls, n: int, q: int) -> "Poly":
        return cls((0,) * n, q)

    def _same_ring(self, other: "Poly") -> None:
        if self.n != other.n or self.q != other.q:
            raise ValueError("polynomials must live in the same R_q")

    def __add__(self, other: "Poly") -> "Poly":
        self._same_ring(other)
        q = self.q
        return Poly(tuple((a + b) % q for a, b in zip(self.coeffs, other.coeffs)), q)

    def __sub__(self, other: "Poly") -> "Poly":
        self._same_ring(other)
        q = self.q
        return Poly(tuple((a - b) % q for a, b in zip(self.coeffs, other.coeffs)), q)

    def __neg__(self) -> "Poly":
        q = self.q
        return Poly(tuple((-c) % q for c in self.coeffs), q)

    def times_const(self, k: int) -> "Poly":
        q = self.q
        return Poly(tuple((k * c) % q for c in self.coeffs), q)

    def __mul__(self, other: "Poly") -> "Poly":
        """Negacyclic convolution: multiplication modulo (x^n + 1, q)."""
        self._same_ring(other)
        n = self.n
        q = self.q
        a = self.coeffs
        b = other.coeffs
        out = [0] * n
        for i, ai in enumerate(a):
            if ai == 0:
                continue
            for j, bj in enumerate(b):
                prod = ai * bj
                k = i + j
                if k < n:
                    out[k] += prod
                else:
                    out[k - n] -= prod
        return Poly(tuple(c % q for c in out), q)

    def to_bytes(self, width: int) -> bytes:
        return b"".join(c.to_bytes(width, "little") for c in self.coeffs)

    @classmethod
    def from_bytes(cls, data: bytes, n: int, q: int, width: int) -> "Poly":
        expected = n * width
        if len(data) != expected:
            raise ValueError(f"expected {expected} bytes, got {len(data)}")
        coeffs = [
            int.from_bytes(data[i * width : (i + 1) * width], "little")
            for i in range(n)
        ]
        if any(c >= q for c in coeffs):
            raise ValueError("coefficient out of range for q")
        return cls(tuple(coeffs), q)


def random_public_param(params: RLWEParams, rng) -> Poly:
    from .gaussian import sample_uniform_zq

    return Poly.from_ints(sample_uniform_zq(params, rng), params.q)


def error_poly(params: RLWEParams, rng) -> Poly:
    from .gaussian import sample_error_vector

    return Poly.from_ints(sample_error_vector(params, rng), params.q)
