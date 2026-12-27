"""The encrypted channel to the desktop: a certificate that is nothing but the key of the box.

No authority vouches for it and none is needed. The desktop kept that key when it paired, and it
compares the key alone: neither the name nor the dates of the certificate mean anything to it.
"""

from __future__ import annotations

import hashlib
import os
import ssl
import tempfile
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from cryptography.x509.oid import NameOID
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

CERT_FILE = "box_tls.crt"
# For tools that insist on checking a name, such as curl or Prometheus.
CERT_NAME = "bastion.local"


def box_certificate(key: Ed25519PrivateKey) -> bytes:
    """PEM, signed by the key itself. The same key always gives the same bytes.

    It has no real expiry, so there is nothing to renew and a wrong clock breaks nothing.
    """
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CERT_NAME)])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(int.from_bytes(hashlib.sha256(raw).digest()[:16]) | 1)
        .not_valid_before(datetime(2025, 1, 1, tzinfo=UTC))
        .not_valid_after(datetime(9999, 12, 31, 23, 59, 59, tzinfo=UTC))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(CERT_NAME)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, algorithm=None)
    )
    return certificate.public_bytes(Encoding.PEM)


def server_context(key: Ed25519PrivateKey) -> ssl.SSLContext:
    """TLS 1.3 only, and every connection proves the key again."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.num_tickets = 0  # a resumed session would skip that proof
    pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    # Python only takes the key from a file. On the box the unit points TMPDIR at memory.
    with tempfile.TemporaryDirectory(prefix="bastion-tls-") as folder:
        path = Path(folder) / "box.pem"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(pem + box_certificate(key))
        context.load_cert_chain(path)
    return context


class TlsOnly:
    """Refuses what reaches a real box in the clear from another computer.

    `bastion_core.serve` only speaks TLS. This is for a box started some other way, such as by the
    systemd unit of an older version: it must not go on answering in the clear.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["scheme"] != "https" and not _is_local(scope):
            reply = JSONResponse(
                {"detail": "This box only answers over TLS; run the provisioner again"}, 403
            )
            await reply(scope, receive, send)
            return
        await self.app(scope, receive, send)


def _is_local(scope: Scope) -> bool:
    try:
        return ip_address((scope.get("client") or ("",))[0]).is_loopback
    except ValueError:
        return False
