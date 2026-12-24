"""Bounds for callers that have not proved who they are: body size and requests per minute."""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Callable

from fastapi import HTTPException, Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

# The largest legitimate body is a signed approval, well under 1 KiB.
MAX_BODY_BYTES = 64 * 1024
MAX_REQUESTS = 30
WINDOW_SECONDS = 60.0
MAX_CLIENTS = 1024


class BodyLimit:
    """Stops reading a request body past the limit, whether or not it declares its length."""

    def __init__(self, app: ASGIApp, limit: int = MAX_BODY_BYTES) -> None:
        self.app = app
        self.limit = limit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        seen = 0

        async def counted() -> Message:
            nonlocal seen
            message = await receive()
            seen += len(message.get("body", b""))
            if seen > self.limit:
                raise HTTPException(413, "Request body is too large")
            return message

        await self.app(scope, counted if scope["type"] == "http" else receive, send)


class RequestLimiter:
    """Sliding window per client address, in memory; the oldest client is forgotten when full."""

    def __init__(
        self,
        limit: int = MAX_REQUESTS,
        window: float = WINDOW_SECONDS,
        max_clients: int = MAX_CLIENTS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.limit = limit
        self.window = window
        self.max_clients = max_clients
        self.clock = clock
        self._seen: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def wait(self, client: str) -> int:
        """Count this request and return 0, or the seconds to wait when over the limit."""
        with self._lock:
            now = self.clock()
            # Put back at the end, so the first key is always the client idle for longest.
            stamps = self._seen.pop(client, deque())
            while stamps and stamps[0] <= now - self.window:
                stamps.popleft()
            while len(self._seen) >= self.max_clients:
                del self._seen[next(iter(self._seen))]
            self._seen[client] = stamps
            if len(stamps) >= self.limit:
                return max(1, math.ceil(stamps[0] + self.window - now))
            stamps.append(now)
            return 0

    def __call__(self, request: Request) -> None:
        """As a FastAPI dependency: 429 once the client is over the limit."""
        seconds = self.wait(request.client.host if request.client else "unknown")
        if seconds:
            raise HTTPException(
                429, "Too many requests; wait a moment", headers={"Retry-After": str(seconds)}
            )
