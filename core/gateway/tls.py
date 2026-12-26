"""
core.gateway.tls — tell the gateway which certificate the caller really used.

uvicorn verifies a client certificate and then forgets it: nothing in the ASGI
scope says who was on the connection. The gateway therefore had only the
footprint the caller typed into a header. This protocol class passes the
verified certificate through, so the two can be compared.

    uvicorn core.gateway.xcp_gateway:app \\
        --http core.gateway.tls:PeerCertProtocol --loop core.gateway.tls:new_loop \\
        --ssl-certfile server.pem --ssl-keyfile server.key \\
        --ssl-ca-certs agents-ca.pem --ssl-cert-reqs 1

`entrypoint.sh` does this when XCP_TLS_CERT is set. --ssl-cert-reqs 1 (optional)
lets health checks and peers reading the node record connect without one; a
governed call without a certificate is refused by the gateway itself.

TLS must end HERE. Behind a proxy that terminates it, the certificate belongs to
the proxy, so use TLS passthrough. The scope key is set by the server and cannot
be reached from a request.
"""

from __future__ import annotations

import asyncio
import os

from uvicorn.protocols.http.h11_impl import H11Protocol

from protocol.http_limits import seconds
from protocol.http_timeouts import CONNECTIONS, HeaderDeadline, address_of

SCOPE_KEY = "xcp.tls"


class PeerCertProtocol(HeaderDeadline, H11Protocol):
    def connection_made(self, transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        tls = transport.get_extra_info("ssl_object")
        der = None
        # 1.3 only: earlier versions can renegotiate to a different certificate.
        if tls is not None and tls.version() == "TLSv1.3":
            der = tls.getpeercert(binary_form=True)
        app = self.app

        async def with_cert(scope, receive, send):
            scope[SCOPE_KEY] = {"der": der}
            await app(scope, receive, send)
        self.app = with_cert


# ── before the handshake ───────────────────────────────────────────────────
# uvicorn hears of a connection once TLS is up, so one that connects and says nothing
# was invisible to every limit and lived for a minute. This listens for plain
# connections, counts each as it arrives, and then starts TLS on it with a deadline.

_starting: set = set()      # the loop holds tasks weakly


class _Early(asyncio.Protocol):
    """Keeps what arrives between the end of the handshake and the server taking over."""

    def __init__(self) -> None:
        self._server, self._kept = None, []

    def attach(self, server, transport) -> None:
        transport.set_protocol(server)
        server.connection_made(transport)
        self._server = server
        for name, args in self._kept:
            getattr(server, name)(*args)
        self._kept.clear()

    def _pass(self, name, *args):
        if self._server is None:
            self._kept.append((name, args))
            return None
        return getattr(self._server, name)(*args)

    def data_received(self, data):
        self._pass("data_received", data)

    def eof_received(self):
        self._pass("eof_received")

    def connection_lost(self, exc):
        self._pass("connection_lost", exc)

    def pause_writing(self):
        self._pass("pause_writing")

    def resume_writing(self):
        self._pass("resume_writing")


class _Door(asyncio.Protocol):
    def __init__(self, loop, server_factory, context, timeout: float) -> None:
        self._loop, self._factory = loop, server_factory
        self._context, self._timeout = context, timeout

    def connection_made(self, transport) -> None:
        address = address_of(transport.get_extra_info("peername"))
        if not CONNECTIONS.take(address):
            transport.abort()           # a reason would need a handshake first
            return
        self._transport = transport
        transport.pause_reading()       # until TLS is listening
        task = self._loop.create_task(self._secure(transport, address))
        _starting.add(task)
        task.add_done_callback(_starting.discard)

    def data_received(self, data: bytes) -> None:
        # Reading is paused until TLS has taken over. Were it not, these bytes would be
        # lost and the handshake would hang, so end it where that can be seen.
        print("[gateway] WARNING: a connection was read before TLS started", flush=True)
        self._transport.abort()

    async def _secure(self, transport, address: str) -> None:
        server = None
        try:
            early = _Early()
            secure = await self._loop.start_tls(
                transport, early, self._context, server_side=True,
                ssl_handshake_timeout=self._timeout)
            if secure is None:          # it left as the handshake ended
                return
            server = self._factory()
            server._counted = address   # connection_lost gives it back from here on
            early.attach(server, secure)
        except (OSError, asyncio.TimeoutError):
            pass                        # not TLS, not ours, too slow, or gone
        finally:
            if server is None:
                CONNECTIONS.give(address)
                transport.abort()


# Not uvloop: taking over a connection there, about one handshake in a hundred lost its
# first bytes and hung (uvloop 0.24.0). tests/test_shared.py would show it again.
class _DoorLoop(asyncio.SelectorEventLoop):
    async def create_server(self, protocol_factory, *args, ssl=None, **kw):
        if ssl is not None:
            serve, timeout = protocol_factory, seconds(os.getenv("XCP_HEADER_TIMEOUT", "10"))
            return await super().create_server(
                lambda: _Door(self, serve, ssl, timeout), *args, **kw)
        return await super().create_server(protocol_factory, *args, **kw)


def new_loop() -> asyncio.AbstractEventLoop:
    """For uvicorn's --loop."""
    return _DoorLoop()
