"""Memory-only P2P session: keygen, shared-key AEAD, no disk."""

from __future__ import annotations

import pickle
import unittest

from dxl_ke import ProtocolError, SequenceEntropy
from dxl_ke.params import DEFAULT_PARAMS
from dxl_ke.ring import Poly
from dxl_p2p import DecryptError, HandshakeError, MemorySession, SessionError, decode_blob
from dxl_p2p.aead import encrypt as aead_encrypt
from dxl_p2p.handshake import (
    VERSION,
    encode_blob,
    initiator_public_size,
    pack_initiator_public,
    pack_responder_public,
    responder_public_size,
)


class TestMemorySession(unittest.TestCase):
    def _handshake(self, seed_a: int = 1, seed_b: int = 2) -> tuple[MemorySession, MemorySession]:
        alice = MemorySession.initiator(rng=SequenceEntropy(seed_a))
        bob = MemorySession.responder(alice.public_key, rng=SequenceEntropy(seed_b))
        alice.accept_peer(bob.public_key)
        return alice, bob

    def test_encrypt_decrypt_roundtrip(self) -> None:
        alice, bob = self._handshake()
        try:
            message = "p2p-memory-only".encode("utf-8")
            blob = alice.encrypt(message)
            self.assertEqual(bob.decrypt(blob), message)
            blob2 = bob.encrypt(b"ack")
            self.assertEqual(alice.decrypt(blob2), b"ack")
        finally:
            alice.close()
            bob.close()

    def test_tampered_ciphertext_fails(self) -> None:
        alice, bob = self._handshake()
        try:
            blob = bytearray(alice.encrypt(b"secret"))
            blob[-1] ^= 0x01
            with self.assertRaises(DecryptError):
                bob.decrypt(bytes(blob))
        finally:
            alice.close()
            bob.close()

    def test_wrong_role_blob_rejected(self) -> None:
        alice = MemorySession.initiator(rng=SequenceEntropy(3))
        try:
            with self.assertRaises(HandshakeError):
                MemorySession.responder(alice.public_key + b"\x00")
            with self.assertRaises(HandshakeError):
                alice.accept_peer(alice.public_key)
        finally:
            alice.close()

    def test_incomplete_initiator_cannot_encrypt(self) -> None:
        alice = MemorySession.initiator(rng=SequenceEntropy(4))
        try:
            with self.assertRaises(SessionError):
                alice.encrypt(b"nope")
        finally:
            alice.close()

    def test_close_wipes_and_blocks_use(self) -> None:
        alice, bob = self._handshake(5, 6)
        blob = alice.encrypt(b"x")
        alice.close()
        with self.assertRaises(SessionError):
            alice.encrypt(b"y")
        with self.assertRaises(SessionError):
            _ = alice.public_key
        self.assertEqual(bob.decrypt(blob), b"x")
        bob.close()

    def test_cannot_pickle(self) -> None:
        alice = MemorySession.initiator(rng=SequenceEntropy(7))
        try:
            with self.assertRaises(TypeError):
                pickle.dumps(alice)
        finally:
            alice.close()

    def test_context_manager_closes(self) -> None:
        with MemorySession.initiator(rng=SequenceEntropy(8)) as alice:
            bob = MemorySession.responder(alice.public_key, rng=SequenceEntropy(9))
            alice.accept_peer(bob.public_key)
            bob.close()
        with self.assertRaises(SessionError):
            alice.encrypt(b"z")

    def test_public_key_contains_no_shared_secret(self) -> None:
        alice, bob = self._handshake(10, 11)
        try:
            key = bytes(alice._shared_key)  # noqa: SLF001 — test only
            self.assertNotIn(key, alice.public_key)
            self.assertNotIn(key, bob.public_key)
            # Foreign key must not decrypt.
            foreign = aead_encrypt(bytearray(b"\x11" * 32), b"hello")
            with self.assertRaises(DecryptError):
                alice.decrypt(foreign)
        finally:
            alice.close()
            bob.close()

    def test_base64_text_path(self) -> None:
        alice = MemorySession.initiator(rng=SequenceEntropy(12))
        bob = MemorySession.responder_text(alice.public_key_text, rng=SequenceEntropy(13))
        alice.accept_peer_text(bob.public_key_text)
        try:
            self.assertEqual(bob.decrypt(alice.encrypt(b"b64")), b"b64")
            self.assertEqual(decode_blob(alice.public_key_text), alice.public_key)
            # whitespace from a chat client must not matter
            spaced = "\n".join(alice.public_key_text[i : i + 60] for i in range(0, 200, 60))
            self.assertTrue(decode_blob(spaced + alice.public_key_text[200:]))
        finally:
            alice.close()
            bob.close()

    def test_blob_sizes_and_version(self) -> None:
        alice = MemorySession.initiator(rng=SequenceEntropy(14))
        bob = MemorySession.responder(alice.public_key, rng=SequenceEntropy(15))
        try:
            self.assertEqual(len(alice.public_key), initiator_public_size())
            self.assertEqual(len(bob.public_key), responder_public_size())
            self.assertEqual(alice.public_key[4], VERSION)
        finally:
            alice.close()
            bob.close()

    def test_version_1_blob_is_refused(self) -> None:
        legacy = b"DXLP" + bytes((1, 1)) + bytes(64)
        with self.assertRaises(HandshakeError):
            MemorySession.responder(legacy)

    def test_garbage_text_is_refused(self) -> None:
        with self.assertRaises(HandshakeError):
            decode_blob("これは公開鍵ではありません")
        with self.assertRaises(HandshakeError):
            decode_blob("   ")
        with self.assertRaises(HandshakeError):
            decode_blob(encode_blob(b"NOPE" + bytes(60)))

    def test_all_zero_handshake_is_refused(self) -> None:
        """The blob that used to force both peers to an all-zero session key."""
        params = DEFAULT_PARAMS
        zeros = Poly.zero(params.n, params.q).to_bytes(params.coeff_byte_len)
        with self.assertRaises(ProtocolError):
            MemorySession.responder(pack_initiator_public(bytes(32), zeros, params))

        alice = MemorySession.initiator(rng=SequenceEntropy(16))
        try:
            evil = pack_responder_public(zeros + bytes(params.n // 8), params)
            with self.assertRaises(ProtocolError):
                alice.accept_peer(evil)
        finally:
            alice.close()


if __name__ == "__main__":
    unittest.main()
