"""The key a box proves itself with, and the signature it puts on its answers.

Anyone on the home network can answer mDNS, so the desktop keeps this key when it pairs. It is also
the key of the box's TLS certificate, and the desktop sends nothing to whoever does not hold it.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import ssl
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from bastion_core.crypto import response_signing_message
from bastion_core.limits import MAX_BODY_BYTES
from bastion_core.tls import box_certificate, server_context

KEY_FILE = "box_ed25519.key"
NONCE_HEADER = "x-bastion-nonce"
SIGNATURE_HEADER = "x-bastion-signature"
NONCE_RE = re.compile(r"[0-9a-f]{32}")


class BoxIdentity:
    def __init__(self, key: Ed25519PrivateKey) -> None:
        self._key = key
        raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.public_key = f"ed25519:{raw.hex()}"
        self.fingerprint = f"SHA256:{hashlib.sha256(raw).hexdigest()[:24].upper()}"

    def sign(self, message: bytes) -> str:
        return self._key.sign(message).hex()

    def certificate(self) -> bytes:
        return box_certificate(self._key)

    def tls_context(self) -> ssl.SSLContext:
        return server_context(self._key)

    @classmethod
    def beside(cls, db_path: str) -> BoxIdentity:
        """The key kept next to the database, made on the first start.

        Not inside it: the database can be read by every local user. A damaged file stops the
        core, because a new key would make every paired computer distrust the box.
        """
        if db_path == ":memory:":
            return cls(Ed25519PrivateKey.generate())
        path = Path(db_path).parent / KEY_FILE
        if not path.exists():
            _create(path)
        try:
            return cls(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(path.read_text("ascii"))))
        except ValueError as exc:
            raise ValueError(f"{path} is damaged: restore it, or delete it to pair again") from exc


def _create(path: Path) -> None:
    raw = Ed25519PrivateKey.generate().private_bytes(
        Encoding.Raw, PrivateFormat.Raw, NoEncryption()
    )
    # Complete before it has its name, and never over an existing key.
    draft = path.with_name(f"{path.name}.{secrets.token_hex(8)}")
    fd = os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write(raw.hex())
            handle.flush()
            os.fsync(handle.fileno())
        os.link(draft, path)
    except FileExistsError:
        pass  # another process was first: its key is the one to use
    finally:
        draft.unlink()


class SignedResponses:
    """Signs the answer to every request that carries a nonce, errors included.

    The signature covers the request too, so an answer cannot be replayed, nor passed off as the
    answer to something else.
    """

    def __init__(self, app: ASGIApp, identity: BoxIdentity) -> None:
        self.app = app
        self.identity = identity

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        nonce = Headers(scope=scope).get(NONCE_HEADER, "") if scope["type"] == "http" else ""
        if not NONCE_RE.fullmatch(nonce):
            await self.app(scope, receive, send)
            return

        # Read first: a refusal may be sent before the body was looked at.
        early: list[Message] = []
        body = bytearray()
        more = True
        while more and len(body) <= MAX_BODY_BYTES:
            message = await receive()
            early.append(message)
            if message["type"] != "http.request":
                break
            body += message.get("body", b"")
            more = message.get("more_body", False)
        request_hash = hashlib.sha256(body).hexdigest()

        async def replay() -> Message:
            return early.pop(0) if early else await receive()

        if len(body) > MAX_BODY_BYTES:
            await self.app(scope, replay, send)  # refused as too large, unsigned
            return

        start: Message = {}
        answer = bytearray()
        started: list[bool] = []

        async def signed(message: Message) -> None:
            if message["type"] == "http.response.start":
                start.update(message)
                return
            if message["type"] != "http.response.body":
                await send(message)
                return
            answer.extend(message.get("body", b""))
            if message.get("more_body", False):
                return
            target = scope.get("raw_path") or scope["path"].encode()
            if scope["query_string"]:
                target += b"?" + scope["query_string"]
            MutableHeaders(scope=start)[SIGNATURE_HEADER] = self.identity.sign(
                response_signing_message(
                    method=scope["method"],
                    target=target.decode("latin-1"),
                    nonce=nonce,
                    request_sha256=request_hash,
                    status=start["status"],
                    body=bytes(answer),
                )
            )
            started.append(True)
            await send(start)
            await send({"type": "http.response.body", "body": bytes(answer)})

        try:
            await self.app(scope, replay, signed)
        except Exception:
            if not started:
                # Unsigned, a full disk would look to the desktop like somebody else's box.
                start.clear()
                answer.clear()
                await JSONResponse({"detail": "Internal Server Error"}, 500)(scope, replay, signed)
            raise  # for the log
