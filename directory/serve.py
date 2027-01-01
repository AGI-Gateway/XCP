"""
directory.serve — run the directory, and answer for the names it gives out.

    ROLE=directory ./entrypoint.sh

One process: it owns the list. Where TLS ends here, a caller who asks for a name this
directory gave a gateway is shown that name's certificate, read from
XCP_DIRECTORY_NAME_CERTS/<name>/{cert,key}.pem. Getting those is somebody else's job
(deploy/aws/node.sh), and a new one is used without a restart.

Status: XCP is a draft proposal.
"""
from __future__ import annotations

import os
import re
import ssl
from pathlib import Path

import uvicorn

_LABEL = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")


class Names:
    """Which certificate to show. Anything it cannot answer gets the directory's own."""

    def __init__(self, base: str, folder: str) -> None:
        self._end, self._folder = "." + base, Path(folder)
        self._held: dict[str, tuple[int, ssl.SSLContext]] = {}

    def __call__(self, sock, name, _ctx):
        try:
            name = (name or "").lower()
            label = name[:-len(self._end)] if name.endswith(self._end) else ""
            if not _LABEL.fullmatch(label):
                return
            at = self._folder / label
            when = (at / "cert.pem").stat().st_mtime_ns
            held = self._held.get(label)
            if held is None or held[0] != when:
                c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                c.minimum_version = ssl.TLSVersion.TLSv1_2
                c.load_cert_chain(at / "cert.pem", at / "key.pem")
                held = self._held[label] = (when, c)
            sock.context = held[1]
        except (OSError, ValueError):
            return


def main() -> None:
    env, tls = os.environ.get, {}
    if env("XCP_TLS_CERT"):
        if not env("XCP_TLS_KEY"):
            raise SystemExit("XCP_TLS_CERT needs XCP_TLS_KEY")
        tls = {"ssl_certfile": env("XCP_TLS_CERT"), "ssl_keyfile": env("XCP_TLS_KEY")}
    c = uvicorn.Config("directory.app:app", host=env("HOST") or "0.0.0.0",
                       port=int(env("PORT") or 8080), http="protocol.http_timeouts:TimedProtocol",
                       **tls)
    c.load()
    if c.ssl is not None and env("XCP_DIRECTORY_DOMAIN") and env("XCP_DIRECTORY_NAME_CERTS"):
        c.ssl.sni_callback = Names(env("XCP_DIRECTORY_DOMAIN"), env("XCP_DIRECTORY_NAME_CERTS"))
    uvicorn.Server(c).run()


if __name__ == "__main__":
    main()
