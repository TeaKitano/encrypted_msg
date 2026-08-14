"""End-to-end Ding-Xie-Lin RLWE key exchange at the DXL-1024 parameters."""

from __future__ import annotations

import unittest

from dxl_ke import (
    DXL1024,
    ProtocolError,
    SequenceEntropy,
    check_peer_poly,
    expand_public_param,
    generate_public_param,
    key_exchange,
    respond,
    start_initiator,
)
from dxl_ke.params import SESSION_KEY_BYTES, RLWEParams
from dxl_ke.ring import Poly

TOY = RLWEParams(n=64, q=65537, sigma=1.0, name="toy")


class TestProtocol(unittest.TestCase):
    def test_alice_and_bob_agree(self) -> None:
        rng = SequenceEntropy(seed=2022)
        public = generate_public_param(TOY, rng)
        alice = start_initiator(public, rng)
        bob_msg, key_b = respond(public, alice.public_bytes(), rng)
        key_a = alice.finish(bob_msg)
        self.assertEqual(key_a, key_b)
        self.assertEqual(len(key_a), SESSION_KEY_BYTES)

    def test_repeated_exchanges_agree(self) -> None:
        for seed in range(5):
            rng = SequenceEntropy(seed=1000 + seed)
            key_a, key_b, _ = key_exchange(TOY, rng)
            self.assertEqual(key_a, key_b, msg=f"seed={seed}")

    def test_independent_sessions_differ(self) -> None:
        k1, _, _ = key_exchange(TOY, SequenceEntropy(1))
        k2, _, _ = key_exchange(TOY, SequenceEntropy(2))
        self.assertNotEqual(k1, k2)

    def test_default_params_agree(self) -> None:
        """One run at the real n = 1024 parameters; slower, so just one."""
        key_a, key_b, public = key_exchange(DXL1024)
        self.assertEqual(key_a, key_b)
        self.assertEqual(len(key_a), SESSION_KEY_BYTES)
        self.assertEqual(len(public.dumps()), 32)

    def test_session_key_is_kdf_output_not_raw_bits(self) -> None:
        """The key must be 32 bytes even though the ring emits n = 1024 bits."""
        rng = SequenceEntropy(11)
        params = RLWEParams(n=512, q=65537, sigma=1.0, name="wide")
        key_a, key_b, _ = key_exchange(params, rng)
        self.assertEqual(key_a, key_b)
        self.assertEqual(len(key_a), SESSION_KEY_BYTES)
        self.assertNotEqual(len(key_a) * 8, params.n)

    def test_public_param_is_derived_from_the_seed(self) -> None:
        rng = SequenceEntropy(7)
        public = generate_public_param(TOY, rng)
        self.assertEqual(public.dumps(), public.seed)
        restored = type(public).loads(public.seed, TOY)
        self.assertEqual(public.poly.coeffs, restored.poly.coeffs)
        self.assertEqual(expand_public_param(public.seed, TOY).coeffs, public.poly.coeffs)

    def test_different_seeds_give_different_m(self) -> None:
        a = expand_public_param(b"\x00" * 32, TOY)
        b = expand_public_param(b"\x01" + b"\x00" * 31, TOY)
        self.assertNotEqual(a.coeffs, b.coeffs)

    def test_message_sizes(self) -> None:
        rng = SequenceEntropy(3)
        public = generate_public_param(TOY, rng)
        alice = start_initiator(public, rng)
        p_a = alice.public_bytes()
        bob_msg, _ = respond(public, p_a, rng)
        width = TOY.n * TOY.coeff_byte_len
        self.assertEqual(len(p_a), width)
        self.assertEqual(len(bob_msg), width + TOY.n // 8)

    def test_zero_polynomial_is_rejected(self) -> None:
        """pA = 0 would force every derived bit to a constant."""
        with self.assertRaises(ProtocolError):
            check_peer_poly(Poly.zero(TOY.n, TOY.q), TOY)

    def test_zero_initiator_message_is_rejected(self) -> None:
        rng = SequenceEntropy(21)
        public = generate_public_param(TOY, rng)
        zeros = Poly.zero(TOY.n, TOY.q).to_bytes(TOY.coeff_byte_len)
        with self.assertRaises(ProtocolError):
            respond(public, zeros, rng)

    def test_zero_responder_message_is_rejected(self) -> None:
        rng = SequenceEntropy(22)
        public = generate_public_param(TOY, rng)
        alice = start_initiator(public, rng)
        zeros = Poly.zero(TOY.n, TOY.q).to_bytes(TOY.coeff_byte_len)
        with self.assertRaises(ProtocolError):
            alice.finish(zeros + bytes(TOY.n // 8))

    def test_honest_polynomials_pass_the_check(self) -> None:
        rng = SequenceEntropy(23)
        public = generate_public_param(TOY, rng)
        alice = start_initiator(public, rng)
        check_peer_poly(alice.p_a, TOY)
        check_peer_poly(public.poly, TOY)


if __name__ == "__main__":
    unittest.main()
