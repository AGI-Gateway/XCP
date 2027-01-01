"""
Start the compiled gateway from a container image, and reach it by TCP and by QUIC.

    pip install cryptography "aioquic>=1.10,<2"
    python scripts/check-fast-image.py ghcr.io/agi-gateway/xcp:0.7.0
    python scripts/check-fast-image.py --here 8443      one that is already running

The tests build the gateway themselves. This is about what people download: that the program
is in it, for this processor, and that a UDP port reaches it.
"""
from __future__ import annotations

import asyncio
import datetime
import json
import os
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

PORT = 8443


def certificates(d: Path) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as s
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    now, ca = datetime.datetime.now(datetime.timezone.utc), None
    for n in ("ca", "gateway", "agent"):
        k = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, n)])
        c = (x509.CertificateBuilder().subject_name(name)
             .issuer_name(ca[1].subject if ca else name).public_key(k.public_key())
             .serial_number(x509.random_serial_number())
             .not_valid_before(now - datetime.timedelta(days=1))
             .not_valid_after(now + datetime.timedelta(days=1))
             .add_extension(x509.BasicConstraints(n == "ca", None), True)
             .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                 (ca[0] if ca else k).public_key()), False)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), False)
             .add_extension(x509.KeyUsage(n != "ca", False, False, False, False, n == "ca",
                                          n == "ca", False, False), True)
             .sign(ca[0] if ca else k, hashes.SHA256()))
        ca = ca or (k, c)
        (d / f"{n}.pem").write_bytes(c.public_bytes(s.Encoding.PEM))
        (d / f"{n}.key").write_bytes(k.private_bytes(
            s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()))


def fingerprint(d: Path) -> str:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from protocol.hashing import digest
    return digest(ssl.PEM_cert_to_DER_cert((d / "agent.pem").read_text()))


def by_tcp(d: Path, port: int) -> None:
    c = ssl.create_default_context(cafile=str(d / "ca.pem"))
    for i in range(40):
        try:
            with urllib.request.urlopen(f"https://localhost:{port}/health", timeout=3,
                                        context=c) as r:
                assert json.load(r)["ok"] is True
                assert r.headers["alt-svc"] == f'h3=":{PORT}"; ma=3600', r.headers
                return
        except OSError:
            if i == 39:
                raise
            time.sleep(0.5)


async def by_quic(d: Path, port: int) -> None:
    from aioquic.asyncio.client import connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration

    class Client(QuicConnectionProtocol):
        def quic_event_received(self, event):
            for e in self.h3.handle_event(event):
                if isinstance(e, HeadersReceived):
                    self.status = dict(e.headers)[b":status"]
                elif isinstance(e, DataReceived):
                    self.body += e.data
                if getattr(e, "stream_ended", False) and not self.done.done():
                    self.done.set_result(None)

        async def ask(self, path: str, body: dict):
            self.body, self.done = b"", asyncio.get_running_loop().create_future()
            n = self._quic.get_next_available_stream_id()
            self.h3.send_headers(n, [(b":method", b"POST"), (b":scheme", b"https"),
                                     (b":authority", b"localhost"), (b":path", path.encode())])
            self.h3.send_data(n, json.dumps(body).encode(), end_stream=True)
            self.transmit()
            await asyncio.wait_for(self.done, 10)
            return int(self.status), self.body

    c = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name="localhost")
    c.load_verify_locations(str(d / "ca.pem"))
    c.load_cert_chain(d / "agent.pem", d / "agent.key")

    def client(quic, stream_handler=None):
        p = Client(quic, stream_handler)
        p.h3 = H3Connection(quic)
        return p
    async with asyncio.timeout(20):
        async with connect("127.0.0.1", port, configuration=c, create_protocol=client) as q:
            s, b = await q.ask("/v1/session/open", {"footprint": fingerprint(d), "tier": "A1xH1"})
            assert s == 200, (s, b)
            # Without a mandate the answer is no, and it is the gateway that says so.
            s, b = await q.ask("/v1/a2t/call", {"server": "s", "tool": "read", "arguments": {}})
            assert s in (401, 403), (s, b)


def main() -> int:
    if sys.argv[1] == "--here":
        d = Path(os.environ["CERTIFICATES"])
        by_tcp(d, int(sys.argv[2]))
        asyncio.run(by_quic(d, int(sys.argv[2])))
        return 0
    image, d = sys.argv[1], Path(tempfile.mkdtemp())
    certificates(d)
    for f in d.iterdir():
        f.chmod(0o644)                      # throwaway keys, read by another user in there
    d.chmod(0o755)
    env = {"ROLE": "fast", "PORT": PORT, "XCP_QUIC_PORT": PORT, "XCP_REGISTRAR": "mtls",
           "XCP_TLS_CERT": "/c/gateway.pem", "XCP_TLS_KEY": "/c/gateway.key",
           "XCP_CLIENT_CA_BUNDLE": "/c/ca.pem", "XCP_JOURNAL": "/tmp/journal",
           "XCP_MANDATE_SIGNERS": "0x" + "11" * 20,
           "XCP_UPSTREAMS": '{"s": "http://127.0.0.1:9/mcp"}'}
    name = subprocess.run(
        ["docker", "run", "-d", "-v", f"{d}:/c:ro", "-p", f"{PORT}:{PORT}/tcp",
         "-p", f"{PORT}:{PORT}/udp", *(x for k, v in env.items() for x in ("-e", f"{k}={v}")),
         image], check=True, capture_output=True, text=True).stdout.strip()
    try:
        by_tcp(d, PORT)
        asyncio.run(by_quic(d, PORT))
        print("the compiled gateway answers by TCP and by QUIC")
    except BaseException:
        subprocess.run(["docker", "logs", name])
        raise
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
