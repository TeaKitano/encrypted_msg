"""Public parameters for the Ding-Xie-Lin RLWE key exchange.

The paper's asymptotic selection (Section 4) is n = λ, q = λ^4, β = λ.
That λ is the security parameter of the reduction, *not* a bit count:
instantiating it with λ = 256 gives n = 256 with q ≈ 2^32, a
modulus-to-noise ratio of ≈ 2^25 that a primal uSVP attack breaks at BKZ
blocksize ≈ 59 (core-SVP ≈ 2^17). See DXL256 below.

DXL1024 is chosen for concrete security instead. Security grows with n
and shrinks as q/σ grows, so σ is kept small and q is only as large as
correctness demands:

    n = 1024, σ = 8, q = 2101249 (prime, q ≡ 1 mod 2n, 22 bits)

Primal uSVP / core-SVP puts this at ≈ 184 bits classical and ≈ 167 bits
quantum, comparable to ML-KEM-768.

Correctness is argued statistically rather than through the paper's
worst-case Lemma 9 (8 n β^2 ≤ q/4 - 2), which would force q ≈ 2^28 and
cost security for no practical benefit. The reconciliation error
2(eA·sB + e'B - sA·eB - e'A) has per-coefficient standard deviation
≈ 922, against a tolerance of q/4 - 2 = 525310: a margin of ≈ 570σ, so
the failure probability is far below 2^-128.

q ≡ 1 (mod 2n) is kept so the ring splits completely and an NTT can
replace the schoolbook convolution if speed ever matters.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RLWEParams:
    """System parameters (q, n, χ bound) shared by both parties."""

    n: int
    q: int
    sigma: float
    name: str = "DXL-1024"

    def __post_init__(self) -> None:
        if self.n < 2 or (self.n & (self.n - 1)) != 0:
            raise ValueError("n must be a power of two")
        if self.q <= 8 or self.q % 2 == 0:
            raise ValueError("q must be an odd integer greater than 8")
        if self.sigma <= 0:
            raise ValueError("sigma must be positive")

    @property
    def key_bits(self) -> int:
        """Raw extractor output, one bit per coefficient. Not the session key."""
        return self.n

    @property
    def key_bytes(self) -> int:
        """Raw extractor output in bytes. Run it through the KDF before use."""
        return self.n // 8

    @property
    def half_q(self) -> int:
        """(q - 1) / 2, used by the robust extractor."""
        return (self.q - 1) // 2

    @property
    def floor_q_over_4(self) -> int:
        return self.q // 4

    @property
    def error_tolerance(self) -> int:
        """δ = q/4 - 2 from Lemma 2."""
        return self.q // 4 - 2

    @property
    def coeff_byte_len(self) -> int:
        """Little-endian bytes needed to store one coefficient in 0..q-1."""
        return (self.q.bit_length() + 7) // 8

    @property
    def coeff_bit_len(self) -> int:
        """Bits sampled per rejection-sampling attempt when expanding m."""
        return self.q.bit_length()


# Smallest prime q ≡ 1 (mod 2n) above the correctness threshold for σ = 8.
DXL1024 = RLWEParams(
    n=1024,
    q=2_101_249,
    sigma=8.0,
    name="DXL-1024",
)

# The paper's λ = 256 instantiation. Estimated core-SVP ≈ 2^17: broken in
# practice, kept only so the weak parameter set can be tested against.
DXL256 = RLWEParams(
    n=256,
    q=4_294_968_833,
    sigma=256.0,
    name="DXL-256-INSECURE",
)

DEFAULT_PARAMS = DXL1024

# Every session key is HKDF output, independent of the ring degree.
SESSION_KEY_BYTES = 32
