"""Which names a request may be addressed to.

The API answers whoever is on the home network, so a web page must not be able to become part
of it: a page whose own domain resolves to the box (DNS rebinding) is same-origin, and CORS does
not apply. Its requests still carry that domain in `Host`, which is what is checked here.
"""

from __future__ import annotations

import os
import re
from ipaddress import ip_address

from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

HOST_RE = re.compile(r"(?:\[(?P<v6>[^\]]*)\]|(?P<name>[^:\[\]@/]*))(?::\d+)?")


def host_allowed(host: str, extra: frozenset[str] = frozenset()) -> bool:
    """True for addresses and names no public DNS can hand out, and for the owner's own."""
    match = HOST_RE.fullmatch(host.strip())
    if not match:
        return False
    if match["v6"] is not None:
        return _is_address(match["v6"])
    name = match["name"].lower().removesuffix(".")
    return "." not in name or name.endswith(".local") or name in extra or _is_address(name)


def _is_address(text: str) -> bool:
    try:
        ip_address(text)
    except ValueError:
        return False
    return True


class HostFilter:
    """Answers 400 to requests addressed to any other name."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        names = os.environ.get("BASTION_ALLOWED_HOSTS", "").lower().split(",")
        self.extra = frozenset(name.strip() for name in names if name.strip())

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            hosts = Headers(scope=scope).getlist("host")
            if not all(host_allowed(host, self.extra) for host in hosts):
                reply = JSONResponse(
                    {"detail": "Unknown host name; add it to BASTION_ALLOWED_HOSTS"}, 400
                )
                await reply(scope, receive, send)
                return
        await self.app(scope, receive, send)
