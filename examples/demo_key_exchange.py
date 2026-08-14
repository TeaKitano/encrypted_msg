#!/usr/bin/env python3
"""Local demonstration of the DXL-1024 Ding-Xie-Lin RLWE key exchange."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from dxl_ke import generate_public_param, key_exchange, respond, start_initiator


def main() -> None:
    public = generate_public_param()
    alice = start_initiator(public)
    bob_msg, key_bob = respond(public, alice.public_bytes())
    key_alice = alice.finish(bob_msg)

    print("m seed bytes   :", len(public.dumps()))
    print("Alice -> Bob   :", len(alice.public_bytes()), "bytes")
    print("Bob -> Alice   :", len(bob_msg), "bytes")
    print("Alice key      :", key_alice.hex())
    print("Bob key        :", key_bob.hex())
    print("keys equal     :", key_alice == key_bob)
    print("session key    :", len(key_alice) * 8, "bits (HKDF output)")

    a2, b2, _ = key_exchange()
    print("second run ok  :", a2 == b2 and a2 != key_alice)


if __name__ == "__main__":
    main()
