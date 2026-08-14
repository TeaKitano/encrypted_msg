Ding-Xie-Lin RLWE key exchange (IACR ePrint 2012/688)

Implements the ring-LWE two-party protocol of Section 4 with the robust
extractor of Section 2.1.

Parameters
----------

The paper's asymptotic selection is n = λ, q = λ^4, β = λ. That λ is the
security parameter of the reduction, not a bit count. Instantiated at
λ = 256 it gives n = 256 with q ≈ 2^32, a modulus-to-noise ratio of about
2^25 that primal uSVP breaks at BKZ blocksize ≈ 59, or roughly 2^17
core-SVP operations. That set is kept as DXL256 for comparison only and its
name is suffixed INSECURE.

The default is DXL1024:

    n = 1024, q = 2101249 (prime, q ≡ 1 mod 2n), σ = 8

Primal uSVP puts it at ≈ 184 bits classical and ≈ 167 bits quantum,
comparable to ML-KEM-768. Correctness is argued statistically: the
reconciliation error has per-coefficient standard deviation ≈ 922 against a
tolerance of q/4 - 2 = 525310, a margin of ≈ 570σ.

Departures from the paper
-------------------------

The public ring element m is expanded from a 32-byte seed with HMAC-SHA256
in counter mode rather than chosen by a peer. Letting one side pick m is a
real weakness: m = 0 collapses every derived key to a constant.

The n reconciliation bits are not used as a key. They go through
HKDF-SHA256 together with a hash of the handshake transcript, producing a
32-byte session key bound to the exact bytes both peers saw.

Peer polynomials are rejected when implausibly many of their centered
coefficients fall within ±q/8, which catches degenerate all-zero blobs.
This is a sanity check, not authentication.

What this does not do
---------------------

The paper proves security against passive adversaries only. Nothing here
authenticates the peer, so an active attacker who can rewrite the handshake
bytes in transit can still sit in the middle. There is no key confirmation,
no replay protection, and no per-direction key separation. The
implementation is not constant time.

This is an academic implementation. It is not a drop-in replacement for
ML-KEM.
