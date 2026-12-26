"""
Refuse an oversized request before it is held in memory.

The per-tier body limit in trustfirewall.limits is checked after the body has been
read, and several endpoints never passed the body to it at all, so anyone who could
reach the port could make a node buffer as much as they cared to send.
"""
from __future__ import annotations

import asyncio
import os

# The largest allowance any tier has. Nothing legitimate is bigger.
MAX_BODY = 16 * 1024 * 1024
# Endpoints that take a small document, several of them before anyone is verified.
MAX_SMALL_BODY = 1024 * 1024


def seconds(text: str) -> float:
    """A timeout setting. There is no way to say "never", which is the hole."""
    n = float(text)
    if not 0 < n <= 3600:
        raise ValueError(f"a timeout must be more than 0 and at most 3600 seconds, not {text}")
    return n


class BodyLimit:
    """
    ASGI middleware. `large` names the paths that may use MAX_BODY. The whole body
    must arrive within XCP_BODY_TIMEOUT, however steadily it trickles in.
    """

    def __init__(self, app, large: tuple[str, ...] = ()) -> None:
        self.app, self.large = app, frozenset(large)
        self.timeout = seconds(os.getenv("XCP_BODY_TIMEOUT", "30"))

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        limit = MAX_BODY if scope.get("path") in self.large else MAX_SMALL_BODY
        declared = dict(scope.get("headers") or []).get(b"content-length", b"")
        if declared.isdigit() and int(declared) > limit:
            return await self._too_large(send, limit)
        # A chunked request declares nothing, so count what actually arrives.
        chunks, size = [], 0
        ends = asyncio.get_running_loop().time() + self.timeout
        while True:
            try:
                message = await asyncio.wait_for(
                    receive(), ends - asyncio.get_running_loop().time())
            except asyncio.TimeoutError:
                return await self._refuse(
                    send, 408, f"the request body did not arrive in {self.timeout:g} seconds")
            if message["type"] != "http.request":
                return                              # the caller went away
            chunks.append(message.get("body", b""))
            size += len(chunks[-1])
            if size > limit:
                return await self._too_large(send, limit)
            if not message.get("more_body"):
                break
        pending = [{"type": "http.request", "body": b"".join(chunks),
                    "more_body": False}]

        async def replay():
            return pending.pop() if pending else await receive()

        await self.app(scope, replay, send)

    async def _too_large(self, send, limit):
        await self._refuse(send, 413, f"request body exceeds {limit} bytes")

    @staticmethod
    async def _refuse(send, status, why):
        body = b'{"error": "%s"}' % why.encode()
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json"),
                                (b"content-length", str(len(body)).encode()),
                                (b"connection", b"close")]})
        await send({"type": "http.response.body", "body": body})
