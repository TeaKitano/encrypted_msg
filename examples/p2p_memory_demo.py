#!/usr/bin/env python3
"""Two in-memory peers exchanging public keys as byte strings (no network, no disk)."""

from __future__ import annotations

from dxl_p2p import MemorySession


def main() -> None:
    with MemorySession.initiator() as alice:
        # Other software would send alice.public_key to Bob here.
        initiator_blob = alice.public_key

        with MemorySession.responder(initiator_blob) as bob:
            # Other software would send bob.public_key back to Alice here.
            alice.accept_peer(bob.public_key)

            ciphertext = alice.encrypt("秘密のメッセージ".encode("utf-8"))
            plaintext = bob.decrypt(ciphertext)
            print("public_key A :", len(initiator_blob), "bytes")
            print("public_key B :", len(bob.public_key), "bytes")
            print("as base64    :", len(alice.public_key_text), "chars to copy")
            print("ciphertext   :", ciphertext.hex())
            print("decrypted    :", plaintext.decode("utf-8"))
            print("ready        :", alice.ready, bob.ready)

        # bob is closed; alice still open until the outer with-block exits.


if __name__ == "__main__":
    main()
