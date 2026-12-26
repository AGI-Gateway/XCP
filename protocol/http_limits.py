"""
Refuse an oversized request before it is held in memory.

The per-tier body limit in trustfirewall.limits is checked after the body has been
read, and several endpoints never passed the body to it at all, so anyone who could
reach the port could make a node buffer as much as they cared to send.
"""
from __future__ import annotations

# The largest allowance any tier has. Nothing legitimate is bigger.
MAX_BODY = 16 * 1024 * 1024
# Endpoints that take a small document, several of them before anyone is verified.
MAX_SMALL_BODY = 1024 * 1024


class BodyLimit:
    """ASGI middleware. `large` names the paths that may use MAX_BODY."""

    def __init__(self, app, large: tuple[str, ...] = ()) -> None:
        self.app, self.large = app, frozenset(large)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        limit = MAX_BODY if scope.get("path") in self.large else MAX_SMALL_BODY
        declared = dict(scope.get("headers") or []).get(b"content-length", b"")
        if declared.isdigit() and int(declared) > limit:
            return await self._refuse(send, limit)
        # A chunked request declares nothing, so count what actually arrives.
        chunks, size = [], 0
        while True:
            message = await receive()
            if message["type"] != "http.request":
                return                              # the caller went away
            chunks.append(message.get("body", b""))
            size += len(chunks[-1])
            if size > limit:
                return await self._refuse(send, limit)
            if not message.get("more_body"):
                break
        pending = [{"type": "http.request", "body": b"".join(chunks),
                    "more_body": False}]

        async def replay():
            return pending.pop() if pending else await receive()

        await self.app(scope, replay, send)

    @staticmethod
    async def _refuse(send, limit):
        body = b'{"error": "request body exceeds %d bytes"}' % limit
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json"),
                                (b"content-length", str(len(body)).encode()),
                                (b"connection", b"close")]})
        await send({"type": "http.response.body", "body": body})
