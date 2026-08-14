"""The Python package and the browser bundle must agree byte for byte.

Two implementations of the same handshake drift easily, and a drift here is
not a loud failure: the two sides derive different keys and every message
just fails to decrypt. These tests run a real session across the language
boundary in both role assignments.

Skipped when node is not installed.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

from dxl_ke.params import DEFAULT_PARAMS
from dxl_ke.xof import expand_public_param
from dxl_p2p import MemorySession, decode_blob

BRIDGE = Path(__file__).resolve().parent / "js_bridge.mjs"
NODE = shutil.which("node")
MESSAGE = "日本語のメッセージ 🔐"


class JsPeer:
    """A node process running docs/js/dxl.js, one session, JSON over pipes."""

    def __init__(self) -> None:
        self.proc = subprocess.Popen(
            [NODE, str(BRIDGE)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

    def call(self, **request: object) -> dict:
        assert self.proc.stdin and self.proc.stdout
        self.proc.stdin.write(json.dumps(request) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError("the js bridge exited unexpectedly")
        response = json.loads(line)
        if "error" in response:
            raise RuntimeError(response["error"])
        return response

    def close(self) -> None:
        assert self.proc.stdin and self.proc.stdout
        self.proc.stdin.close()
        self.proc.wait(timeout=30)
        self.proc.stdout.close()


@unittest.skipUnless(NODE, "node is not installed")
class TestPythonJsInterop(unittest.TestCase):
    def test_seed_expansion_matches(self) -> None:
        """Both sides must expand the same m from the same seed."""
        peer = JsPeer()
        try:
            for seed in (bytes(range(32)), bytes(32), b"\xff" * 32):
                js = peer.call(op="expand", seed=seed.hex())["coeffs"]
                python = expand_public_param(seed, DEFAULT_PARAMS)
                self.assertEqual([str(c) for c in python.coeffs], js)
        finally:
            peer.close()

    def test_python_initiator_js_responder(self) -> None:
        peer = JsPeer()
        alice = MemorySession.initiator()
        try:
            bob_public = peer.call(op="responder", peer=alice.public_key_text)["public_key"]
            alice.accept_peer_text(bob_public)

            sent = peer.call(op="decrypt", ciphertext=alice.encrypt(MESSAGE.encode()).hex())
            self.assertEqual(sent["text"], MESSAGE)

            back = peer.call(op="encrypt", text="ack")["ciphertext"]
            self.assertEqual(alice.decrypt(bytes.fromhex(back)), b"ack")
        finally:
            alice.close()
            peer.close()

    def test_js_initiator_python_responder(self) -> None:
        peer = JsPeer()
        alice_public = peer.call(op="initiator")["public_key"]
        bob = MemorySession.responder(decode_blob(alice_public))
        try:
            self.assertTrue(peer.call(op="accept", peer=bob.public_key_text)["ready"])

            sent = peer.call(op="decrypt", ciphertext=bob.encrypt(MESSAGE.encode()).hex())
            self.assertEqual(sent["text"], MESSAGE)

            back = peer.call(op="encrypt", text="ack")["ciphertext"]
            self.assertEqual(bob.decrypt(bytes.fromhex(back)), b"ack")
        finally:
            bob.close()
            peer.close()


if __name__ == "__main__":
    unittest.main()
