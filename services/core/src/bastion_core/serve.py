"""Serves the core over TLS with the key of the box: `python -m bastion_core.serve`.

The sandbox needs none of this, because it only answers this computer: it runs under plain uvicorn.
"""

from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path

import uvicorn
from starlette.types import ASGIApp

from bastion_core.identity import BoxIdentity
from bastion_core.tls import CERT_FILE


def tls_server(app: ASGIApp, identity: BoxIdentity, *, host: str, port: int) -> uvicorn.Server:
    # No proxy headers: whoever connects must not be able to say who it is, nor that it used TLS.
    config = uvicorn.Config(app, host=host, port=port, proxy_headers=False)
    config.load()
    config.ssl = identity.tls_context()
    return uvicorn.Server(config)


def publish_certificate(identity: BoxIdentity, db_path: str) -> Path:
    """Leaves the public certificate beside the database, for tools other than the desktop."""
    path = Path(db_path).parent / CERT_FILE
    draft = path.with_name(f"{path.name}.{secrets.token_hex(8)}")
    fd = os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, "wb") as handle:
        handle.write(identity.certificate())
    os.replace(draft, path)
    return path


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m bastion_core.serve", description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8420)
    args = parser.parse_args()

    from bastion_core.app import DB_PATH, app  # opens the database, so not for --help

    identity = app.state.engine.identity
    server = tls_server(app, identity, host=args.host, port=args.port)
    publish_certificate(identity, DB_PATH)
    server.run()
    if not server.started:
        sys.exit(3)  # as uvicorn does, so that systemd starts it again


if __name__ == "__main__":
    main()
