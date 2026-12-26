"""
Close a connection whose request headers do not finish arriving.

uvicorn has a timeout for a connection that is idle between requests and none for
one that sends half a header and waits. The body has its own deadline, in
protocol.http_limits.BodyLimit. Together they are the front a proxy would be, and
they run inside the server because a proxy in front of the gateway that ends TLS
would show it the proxy's certificate in place of the agent's.

    uvicorn core.server.xcp_server:app --http protocol.http_timeouts:TimedProtocol

`entrypoint.sh` does this for every role. XCP_HEADER_TIMEOUT is in seconds.
"""
from __future__ import annotations

import os

try:
    from uvicorn.protocols.http.httptools_impl import HttpToolsProtocol as _Http
except ImportError:                                     # httptools is optional
    from uvicorn.protocols.http.h11_impl import H11Protocol as _Http

from .http_limits import seconds


class HeaderDeadline:
    """Mixin for a uvicorn protocol class. The clock covers one request's headers."""
    _timer = None

    def connection_made(self, transport) -> None:
        super().connection_made(transport)
        self._await_headers()

    def data_received(self, data: bytes) -> None:
        super().data_received(data)
        if self.cycle is not None and not self.cycle.response_complete:
            self._stop_waiting()                        # the headers are in
        elif self._timer is None:
            self._await_headers()                       # part of the next request

    def connection_lost(self, exc) -> None:
        self._stop_waiting()
        super().connection_lost(exc)

    def _await_headers(self) -> None:
        self._timer = self.loop.call_later(
            seconds(os.getenv("XCP_HEADER_TIMEOUT", "10")), self._too_slow)

    def _stop_waiting(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

    def _too_slow(self) -> None:
        self._timer = None
        if not self.transport.is_closing():
            self.transport.write(b"HTTP/1.1 408 Request Timeout\r\nConnection: close\r\n"
                                 b"Content-Length: 0\r\n\r\n")
            self.transport.close()


class TimedProtocol(HeaderDeadline, _Http):
    pass
