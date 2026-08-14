"""Stdin/stdout driver for another program. No files, no sockets, one session in RAM.

Each line is a JSON object. Handshake blobs are base64 (hex is still
accepted on input); ciphertext stays hex. Example:

    {"op": "initiator"}
    {"op": "responder", "peer_public_key": "<base64>"}
    {"op": "accept", "peer_public_key": "<base64>"}
    {"op": "encrypt", "text": "hello"}
    {"op": "decrypt", "ciphertext": "<hex>"}
    {"op": "public_key"}
    {"op": "close"}

Whatever program drives this pipe sees the plaintext of every message. It
is inside the trust boundary; the browser UI in docs/, where the user only
ever copies ciphertext, is not.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from .handshake import decode_blob
from .session import MemorySession, SessionError

_session: MemorySession | None = None


def _ok(**fields: Any) -> dict[str, Any]:
    return {"ok": True, **fields}


def _err(message: str) -> dict[str, Any]:
    return {"ok": False, "error": message}


def _require_session() -> MemorySession:
    if _session is None:
        raise SessionError("no session in memory; call initiator or responder first")
    return _session


def handle(req: dict[str, Any]) -> dict[str, Any]:
    global _session
    op = req.get("op")
    if op == "initiator":
        if _session is not None:
            _session.close()
        _session = MemorySession.initiator()
        return _ok(role="initiator", public_key=_session.public_key_text)
    if op == "responder":
        peer = decode_blob(req["peer_public_key"])
        if _session is not None:
            _session.close()
        _session = MemorySession.responder(peer)
        return _ok(role="responder", public_key=_session.public_key_text, ready=True)
    if op == "accept":
        sess = _require_session()
        sess.accept_peer(decode_blob(req["peer_public_key"]))
        return _ok(ready=True)
    if op == "public_key":
        sess = _require_session()
        return _ok(role=sess.role, public_key=sess.public_key_text, ready=sess.ready)
    if op == "encrypt":
        sess = _require_session()
        if "plaintext_hex" in req:
            pt = bytes.fromhex(req["plaintext_hex"])
        else:
            pt = str(req.get("text", "")).encode("utf-8")
        return _ok(ciphertext=sess.encrypt(pt).hex())
    if op == "decrypt":
        sess = _require_session()
        pt = sess.decrypt(bytes.fromhex(req["ciphertext"]))
        out: dict[str, Any] = {"ok": True, "plaintext_hex": pt.hex()}
        try:
            out["text"] = pt.decode("utf-8")
        except UnicodeDecodeError:
            pass
        return out
    if op == "close":
        if _session is not None:
            _session.close()
            _session = None
        return _ok(closed=True)
    return _err(f"unknown op: {op!r}")


def main() -> None:
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            if not isinstance(req, dict):
                resp = _err("request must be a JSON object")
            else:
                resp = handle(req)
        except Exception as exc:  # noqa: BLE001 — stdio glue reports any failure
            resp = _err(str(exc))
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()
    if _session is not None:
        _session.close()


if __name__ == "__main__":
    main()
