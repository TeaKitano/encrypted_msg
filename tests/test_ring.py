"""Ring R_q = Z_q[x]/(x^n + 1) arithmetic."""

from __future__ import annotations

import unittest

from dxl_ke.params import DXL256
from dxl_ke.ring import Poly


class TestRing(unittest.TestCase):
    def test_x_n_equals_minus_one(self) -> None:
        q = 17
        n = 8
        x = Poly.from_ints([0, 1] + [0] * (n - 2), q)
        xn = Poly.zero(n, q)
        acc = Poly.from_ints([1] + [0] * (n - 1), q)
        for _ in range(n):
            acc = acc * x
        xn = acc
        minus_one = Poly.from_ints([-1] + [0] * (n - 1), q)
        self.assertEqual(xn.coeffs, minus_one.coeffs)

    def test_commutative(self) -> None:
        q, n = 17, 8
        a = Poly.from_ints([1, 2, 3, 4, 0, 0, 0, 1], q)
        b = Poly.from_ints([5, 0, 1, 2, 3, 4, 5, 6], q)
        self.assertEqual((a * b).coeffs, (b * a).coeffs)

    def test_associative_with_public_m(self) -> None:
        q, n = 17, 8
        m = Poly.from_ints(list(range(n)), q)
        sa = Poly.from_ints([1, 0, 1, 0, 1, 0, 1, 0], q)
        sb = Poly.from_ints([0, 1, 0, 1, 0, 1, 0, 1], q)
        left = (m * sa) * sb
        right = sa * (m * sb)
        self.assertEqual(left.coeffs, right.coeffs)

    def test_serialization_roundtrip(self) -> None:
        params = DXL256
        coeffs = [(i * 1234567 + 9) % params.q for i in range(params.n)]
        p = Poly.from_ints(coeffs, params.q)
        data = p.to_bytes(params.coeff_byte_len)
        q2 = Poly.from_bytes(data, params.n, params.q, params.coeff_byte_len)
        self.assertEqual(p.coeffs, q2.coeffs)

    def test_plus_twice_error(self) -> None:
        q, n = 17, 4
        a = Poly.from_ints([1, 2, 3, 4], q)
        e = Poly.from_ints([1, 1, 1, 1], q)
        got = a + e.times_const(2)
        self.assertEqual(got.coeffs, (3, 4, 5, 6))


if __name__ == "__main__":
    unittest.main()
