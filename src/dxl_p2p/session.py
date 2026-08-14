"""Ephemeral P2P session: keygen, shared-key AEAD, RAM only.

Nothing in this module opens files or writes keys to disk.

``close()`` overwrites the shared key and drops the RLWE secrets, but that
is best effort only. CPython copies immutable ``bytes`` and ``int`` objects
freely and the process is not mlocked, so key material can still survive in
the heap until garbage collection and can be paged out to swap or captured
in a core dump. Treat "nothing is stored" as a statement about what this
code writes, not a guarantee about the operating system.
"""

from __future__ import annotations

import gc
from typing import Literal

from dxl_ke.gaussian import Entropy, SecretsEntropy
from dxl_ke.params import DEFAULT_PARAMS, RLWEParams
from dxl_ke.protocol import (
    Initiator,
    PublicParam,
    generate_public_param,
    respond,
    start_initiator,
)

from . import aead
from .handshake import (
    HandshakeError,
    decode_blob,
    encode_blob,
    pack_initiator_public,
    pack_responder_public,
    unpack_initiator_public,
    unpack_responder_public,
)
from .memory import hold_secret, wipe_bytearray

Role = Literal["initiator", "responder"]


class SessionError(RuntimeError):
    """The session is closed, incomplete, or used in the wrong role."""


class MemorySession:
    """One peer's in-memory state for DXL key exchange plus AES-256-GCM.

    Typical flow (some other program carries the public blobs):

        alice = MemorySession.initiator()
        send(alice.public_key)

        bob = MemorySession.responder(alice.public_key)
        send(bob.public_key)

        alice.accept_peer(bob.public_key)
        ct = alice.encrypt(b"hello")
        pt = bob.decrypt(ct)
    """

    def __init__(self) -> None:
        self._role: Role | None = None
        self._params: RLWEParams = DEFAULT_PARAMS
        self._public_key: bytes | None = None
        self._initiator: Initiator | None = None
        self._shared_key: bytearray | None = None
        self._closed = False

    def __enter__(self) -> "MemorySession":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def __getstate__(self) -> object:
        raise TypeError("MemorySession cannot be pickled or saved to storage")

    def __setstate__(self, state: object) -> None:
        raise TypeError("MemorySession cannot be restored from storage")

    @classmethod
    def initiator(
        cls,
        params: RLWEParams = DEFAULT_PARAMS,
        rng: Entropy | None = None,
    ) -> "MemorySession":
        """Generate an ephemeral secret/public pair (Alice). Public key is m || pA."""
        rng = rng or SecretsEntropy()
        sess = cls()
        public_m = generate_public_param(params, rng)
        alice = start_initiator(public_m, rng)
        sess._role = "initiator"
        sess._params = params
        sess._initiator = alice
        sess._public_key = pack_initiator_public(public_m.seed, alice.public_bytes(), params)
        return sess

    @classmethod
    def responder(
        cls,
        initiator_public_key: bytes,
        params: RLWEParams = DEFAULT_PARAMS,
        rng: Entropy | None = None,
    ) -> "MemorySession":
        """Generate an ephemeral secret/public pair (Bob) and derive the shared key."""
        rng = rng or SecretsEntropy()
        seed, p_a = unpack_initiator_public(initiator_public_key, params)
        public_m = PublicParam.loads(seed, params)
        resp_msg, shared = respond(public_m, p_a, rng)
        sess = cls()
        sess._role = "responder"
        sess._params = params
        sess._public_key = pack_responder_public(resp_msg, params)
        sess._shared_key = hold_secret(shared)
        return sess

    @classmethod
    def responder_text(
        cls,
        initiator_public_key: str,
        params: RLWEParams = DEFAULT_PARAMS,
        rng: Entropy | None = None,
    ) -> "MemorySession":
        """``responder`` on a pasted base64 (or legacy hex) blob."""
        return cls.responder(decode_blob(initiator_public_key), params, rng)

    @property
    def role(self) -> Role:
        self._ensure_open()
        if self._role is None:
            raise SessionError("session has no role")
        return self._role

    @property
    def public_key(self) -> bytes:
        """Bytes to hand to the other program. Contains no secret key."""
        self._ensure_open()
        if self._public_key is None:
            raise SessionError("public key is not available")
        return self._public_key

    @property
    def public_key_text(self) -> str:
        """The same bytes as base64, for pasting into another application."""
        return encode_blob(self.public_key)

    def accept_peer_text(self, responder_public_key: str) -> None:
        """``accept_peer`` on a pasted base64 (or legacy hex) blob."""
        self.accept_peer(decode_blob(responder_public_key))

    @property
    def ready(self) -> bool:
        return (not self._closed) and self._shared_key is not None

    def accept_peer(self, responder_public_key: bytes) -> None:
        """Initiator only: consume Bob's public key and derive the shared key."""
        self._ensure_open()
        if self._role != "initiator" or self._initiator is None:
            raise SessionError("only the initiator can accept a responder public key")
        if self._shared_key is not None:
            raise SessionError("shared key is already established")
        resp_msg = unpack_responder_public(responder_public_key, self._params)
        shared = self._initiator.finish(resp_msg)
        self._shared_key = hold_secret(shared)
        self._drop_initiator()

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        self._require_key()
        return aead.encrypt(self._shared_key, plaintext, aad)

    def decrypt(self, blob: bytes, aad: bytes = b"") -> bytes:
        self._require_key()
        return aead.decrypt(self._shared_key, blob, aad)

    def close(self) -> None:
        """Wipe the shared key and drop ephemeral RLWE secrets. Idempotent."""
        if self._closed:
            return
        wipe_bytearray(self._shared_key)
        self._shared_key = None
        self._drop_initiator()
        self._public_key = None
        self._role = None
        self._closed = True
        gc.collect()

    def _drop_initiator(self) -> None:
        if self._initiator is not None:
            self._initiator.s_a = None  # type: ignore[assignment]
            self._initiator.p_a = None  # type: ignore[assignment]
            self._initiator.m = None  # type: ignore[assignment]
            self._initiator.seed = b""
            self._initiator = None

    def _ensure_open(self) -> None:
        if self._closed:
            raise SessionError("session is closed")

    def _require_key(self) -> None:
        self._ensure_open()
        if self._shared_key is None:
            raise SessionError("shared key is not established yet")


__all__ = ["HandshakeError", "MemorySession", "SessionError"]
