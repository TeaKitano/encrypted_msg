"""Robust extractor properties from ePrint 2012/688, Lemma 2 and Lemma 3."""

from __future__ import annotations

import unittest

from dxl_ke.extractor import extract_bit, signal_bit, sigma0, sigma1
from dxl_ke.gaussian import centered


class TestExtractorSmallQ(unittest.TestCase):
    q = 17  # odd, > 8

    def test_sigma0_interval(self) -> None:
        t = self.q // 4  # 4
        for x in range(self.q):
            c = centered(x, self.q)
            expected = 0 if -t <= c <= t else 1
            self.assertEqual(sigma0(x, self.q), expected)

    def test_sigma1_interval(self) -> None:
        t = self.q // 4
        for x in range(self.q):
            c = centered(x, self.q)
            expected = 0 if (-t + 1) <= c <= (t + 1) else 1
            self.assertEqual(sigma1(x, self.q), expected)

    def test_lemma2_even_close_values_agree(self) -> None:
        q = self.q
        delta = q // 4 - 2  # 2
        for y in range(q):
            for b in (0, 1):
                sigma = signal_bit(y, q, b)
                for eps in range(-delta // 2, delta // 2 + 1):
                    x = (y + 2 * eps) % q
                    diff = centered(x - y, q)
                    if abs(diff) > delta:
                        continue
                    self.assertEqual(
                        extract_bit(x, sigma, q),
                        extract_bit(y, sigma, q),
                        msg=f"x={x} y={y} eps={eps} b={b}",
                    )

    def test_extract_is_a_bit(self) -> None:
        q = self.q
        for x in range(q):
            for sigma in (0, 1):
                self.assertIn(extract_bit(x, sigma, q), (0, 1))


if __name__ == "__main__":
    unittest.main()
