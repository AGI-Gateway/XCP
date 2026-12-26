"""
Close a connection whose request headers do not finish arriving, and refuse one more
than an address, or this process, may hold open.

uvicorn has a timeout for a connection that is idle between requests and none for
one that sends half a header and waits. The body has its own deadline, in
protocol.http_limits.BodyLimit. Together they are the front a proxy would be, and
they run inside the server because a proxy in front of the gateway that ends TLS
would show it the proxy's certificate in place of the agent's.

    uvicorn core.server.xcp_server:app --http protocol.http_timeouts:TimedProtocol

`entrypoint.sh` does this for every role. XCP_HEADER_TIMEOUT is in seconds.

Connections are counted per process. An address is an IPv4 address or an IPv6 /64,
which is what one customer is given. core.gateway.tls counts from the moment a
connection arrives and gives its TLS handshake the header timeout too.
"""
from __future__ import annotations

import ipaddress
import os
from collections import Counter

try:
    from uvicorn.protocols.http.httptools_impl import HttpToolsProtocol as _Http
except ImportError:                                     # httptools is optional
    from uvicorn.protocols.http.h11_impl import H11Protocol as _Http

from .http_limits import seconds


def _at_least(least: int, text: str) -> int:
    n = int(text)
    if n < least:
        raise ValueError(f"a connection limit must be at least {least}, not {n}")
    return n


def address_of(peer) -> str:
    """Whose connection this is, or "" where there is no address (a unix socket)."""
    try:
        ip = ipaddress.ip_address(peer[0].partition("%")[0])
    except (TypeError, IndexError, ValueError, AttributeError):
        return ""
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip if ip.version == 4 else ipaddress.ip_network((ip, 64), strict=False))


class Connections:
    """How many are open, by address. One event loop, so no lock."""

    def __init__(self) -> None:
        # Read when the server starts, so a bad value stops the start.
        self.each = _at_least(0, os.getenv("XCP_MAX_CONNECTIONS_PER_ADDRESS", "256"))  # 0 is off
        self.most = _at_least(1, os.getenv("XCP_MAX_CONNECTIONS", "1000"))
        self.open: Counter = Counter()
        self.total = 0

    def take(self, address: str) -> bool:
        if self.total >= self.most or (
                address and self.each and self.open.get(address, 0) >= self.each):
            return False
        self.total += 1
        self.open[address] += 1
        return True

    def give(self, address: str) -> None:
        self.total -= 1
        self.open[address] -= 1
        if not self.open[address]:
            del self.open[address]                      # so the table cannot grow


CONNECTIONS = Connections()


class HeaderDeadline:
    """Mixin for a uvicorn protocol class. The clock covers one request's headers."""
    _timer = None
    _counted = None                                     # the address, while it counts

    def connection_made(self, transport) -> None:
        super().connection_made(transport)
        if self._counted is not None:                   # at the door, by core.gateway.tls
            self._await_headers()
            return
        address = address_of(transport.get_extra_info("peername"))
        if not CONNECTIONS.take(address):
            transport.write(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n"
                            b"Retry-After: 5\r\nContent-Length: 0\r\n\r\n")
            transport.close()
            return
        self._counted = address
        self._await_headers()

    def data_received(self, data: bytes) -> None:
        super().data_received(data)
        if self.cycle is not None and not self.cycle.response_complete:
            self._stop_waiting()                        # the headers are in
        elif self._timer is None:
            self._await_headers()                       # part of the next request

    def connection_lost(self, exc) -> None:
        self._stop_waiting()
        if self._counted is not None:
            CONNECTIONS.give(self._counted)
            self._counted = None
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
