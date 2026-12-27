"""A real box and someone in the middle, on free ports of this computer.

Run by `apps/desktop/e2e/realBox.test.ts`: it prints the ports as one line of JSON, answers every
line it gets with all that the one in the middle has read and sent so far, and ends with its input.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route
from starlette.types import ASGIApp

from bastion_core.identity import BoxIdentity, SignedResponses
from bastion_core.serve import tls_server


@contextmanager
def running(app: ASGIApp, identity: BoxIdentity) -> Iterator[int]:
    server = tls_server(app, identity, host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert server.started
    try:
        yield server.servers[0].sockets[0].getsockname()[1]
    finally:
        server.should_exit = True
        thread.join(10)


def in_the_middle(box: str, seen: list[str]) -> tuple[ASGIApp, BoxIdentity]:
    """Ends the TLS of the desktop with a key of its own, and hands everything on to the box.

    It signs the answers again, so they are as good as the ones of any box with that key.
    """
    identity = BoxIdentity.beside(":memory:")
    client = httpx.AsyncClient(verify=False, timeout=30)

    async def relay(request: Request) -> Response:
        body = await request.body()
        headers = {"host": "bastion", "content-type": "application/json"}
        answer = await client.request(
            request.method, box + request.url.path, content=body, headers=headers
        )
        seen.append(f"{request.method} {request.url.path} {body!r} -> {answer.content!r}")
        return Response(answer.content, answer.status_code, media_type="application/json")

    routes = [Route("/{path:path}", relay, methods=["GET", "POST"])]
    return SignedResponses(Starlette(routes=routes), identity), identity


def main() -> None:
    os.environ["BASTION_PAIRING_CODE"] = "BSTN-4829-K7Q2"
    from bastion_core.app import create_app

    answers, sys.stdout = sys.stdout, sys.stderr  # the server logs its requests to stdout
    seen: list[str] = []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        app = create_app(db_path=f"{folder}/core.db", mode="live", agent_secret="e2e-test-secret")
        with running(app, app.state.engine.identity) as box:
            middle, identity = in_the_middle(f"https://127.0.0.1:{box}", seen)
            with running(middle, identity) as port:
                print(json.dumps({"box": box, "middle": port}), file=answers, flush=True)
                for _ in sys.stdin:
                    print(json.dumps(seen), file=answers, flush=True)


if __name__ == "__main__":
    main()
