"""
core.gateway.tls — tell the gateway which certificate the caller really used.

uvicorn verifies a client certificate and then forgets it: nothing in the ASGI
scope says who was on the connection. The gateway therefore had only the
footprint the caller typed into a header. This protocol class passes the
verified certificate through, so the two can be compared.

    uvicorn core.gateway.xcp_gateway:app \\
        --http core.gateway.tls:PeerCertProtocol \\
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

from uvicorn.protocols.http.h11_impl import H11Protocol

from protocol.http_timeouts import HeaderDeadline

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
