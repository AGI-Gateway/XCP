"""
The open door: anyone gets a certificate, and it opens Hell and nothing more.

    python tests/test_door.py
"""
from __future__ import annotations

import http.server
import json
import os
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from cryptography import x509                                       # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization as ser  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa       # noqa: E402

import test_directory as D                                          # noqa: E402
from protocol import mandate as M                                   # noqa: E402
from protocol.hashing import digest                                 # noqa: E402
from trust.door import Door, DoorError, prepare                     # noqa: E402

pki = D.pki


def csr(key=None, name="root"):
    key = key or ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    return (x509.CertificateSigningRequestBuilder().subject_name(subject)
            .add_extension(x509.BasicConstraints(True, None), True)
            .sign(key, hashes.SHA256()).public_bytes(ser.Encoding.PEM).decode())


@pytest.fixture
def where(tmp_path):
    prepare(str(tmp_path / "door"))
    return str(tmp_path / "door")


def test_it_signs_the_key_and_nothing_the_caller_wrote(where):
    door = Door(where)
    got = door.issue(csr(name="admin"), "1.2.3.4")
    c = x509.load_pem_x509_certificate(got["certificate"].encode())
    assert c.subject.rfc4514_string().startswith("CN=open-")
    assert not c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert got["footprint"] == digest(c.public_bytes(ser.Encoding.DER))
    assert got["notAfter"] - time.time() <= 86400
    assert door.holds(got["footprint"]) and not door.holds("0x" + "1" * 64)


def test_it_refuses_what_is_not_a_sound_request(where):
    door = Door(where)
    good = csr()
    other = csr()
    mixed = x509.load_pem_x509_csr(good.encode()).public_bytes(ser.Encoding.DER)
    bad = bytearray(mixed)
    bad[-1] ^= 1
    import base64
    forged = ("-----BEGIN CERTIFICATE REQUEST-----\n" + base64.encodebytes(bytes(bad)).decode()
              + "-----END CERTIFICATE REQUEST-----\n")
    weak = csr(rsa.generate_private_key(65537, 1024))
    for what in ("", None, 5, "hello", "x" * 9000, forged, weak,
                 csr(ec.generate_private_key(ec.SECP521R1()))):
        with pytest.raises(DoorError):
            door.issue(what, "a")
    assert not door._asked.get("a"), "a refused request costs none of the allowance"
    door.issue(other, "a")


def test_a_few_an_hour_for_an_address_and_a_most_for_everyone(where):
    now = [1_900_000_000.0]
    door = Door(where, clock=lambda: now[0], per_hour=2, most=3)
    one = csr()
    door.issue(one, "a"), door.issue(one, "a")
    with pytest.raises(DoorError) as e:
        door.issue(one, "a")
    assert e.value.status == 429
    door.issue(one, "b")
    with pytest.raises(DoorError) as e:
        door.issue(one, "c")
    assert e.value.status == 503
    now[0] += 86401
    fp = door.issue(one, "a")["footprint"]
    assert list(door._held) == [fp], "lapsed ones are forgotten"


def test_the_authority_is_kept_and_remade_before_it_lapses(where, monkeypatch, pki):
    before = Path(where, "ca.pem").read_bytes()
    assert os.stat(Path(where, "ca.key")).st_mode & 0o777 == 0o600
    bundle = prepare(where, str(pki / "ca.pem"))
    assert Path(where, "ca.pem").read_bytes() == before
    assert Path(bundle).read_bytes().count(b"BEGIN CERTIFICATE") == 2
    import trust.door as mod
    monkeypatch.setattr(mod, "CA_RENEW_DAYS", 2000)
    prepare(where)
    assert Path(where, "ca.pem").read_bytes() != before


def test_it_knows_its_own_after_a_restart_and_no_one_elses(where, tmp_path, pki):
    got = Door(where).issue(csr(), "a")
    der = x509.load_pem_x509_certificate(got["certificate"].encode()).public_bytes(ser.Encoding.DER)
    again = Door(where)
    assert not again.holds(got["footprint"])
    assert again.signed(der) and again.holds(got["footprint"])
    prepare(str(tmp_path / "second"))
    assert not Door(str(tmp_path / "second")).signed(der)
    agent = x509.load_pem_x509_certificate((pki / "agent.pem").read_bytes())
    assert not again.signed(agent.public_bytes(ser.Encoding.DER)) and not again.signed(None)


# ── a real gateway ──

class Tools(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["content-length"])))
        out = json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": {
            "content": [{"type": "text", "text": "hello"}]}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def gateway(pki, tmp_path_factory):
    d = tmp_path_factory.mktemp("gw")
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Tools)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    (d / "reach.json").write_text('{"tool:low.*": "hell", "tool:mid.*": "hearth"}')
    at = f"http://127.0.0.1:{srv.server_port}"
    n = D.Node(pki, d / "n", 0, D.free(), XCP_OPEN_DOOR=str(d / "door"),
               XCP_REACH=str(d / "reach.json"), XCP_STANDING_STATE=str(d / "standing.json"),
               XCP_UPSTREAMS=json.dumps({"low": at, "mid": at}),
               XCP_CLIENT_CA_BUNDLE=prepare(str(d / "door"), str(pki / "ca.pem")))
    n.dir = d
    n.start()
    yield n
    n.stop()
    srv.shutdown()


class Stranger:
    """Someone with an address of their own, since an address is what is metered."""
    last = 1

    def __init__(self, gw, d, address=""):
        d.mkdir()
        if not address:
            Stranger.last += 1
            address = f"127.0.0.{Stranger.last}"
        self.address, self.gw, self.d = address, gw, d
        key = ec.generate_private_key(ec.SECP256R1())
        (d / "agent.key").write_bytes(key.private_bytes(
            ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
        r = self.client().post("/v1/enrol", json={"csr": csr(key)})
        assert r.status_code == 200, r.text
        (d / "agent.pem").write_text(r.json()["certificate"])
        self.fp, self.http = r.json()["footprint"], self.client(True)

    def client(self, known=False):
        ctx = ssl.create_default_context(cafile=str(self.gw.pki / "ca.pem"))
        if known:
            ctx.load_cert_chain(self.d / "agent.pem", self.d / "agent.key")
        c = httpx.Client(base_url=f"https://localhost:{self.gw.port}", timeout=10, trust_env=False,
                         transport=httpx.HTTPTransport(verify=ctx, local_address=self.address))
        self.gw.open.append(c)
        return c

    def call(self, server, args=None, **headers):
        return self.http.post(f"/mcp/{server}", headers={
            "Accept": "application/json, text/event-stream",
            **{k.replace("_", "-"): v for k, v in headers.items()}}, json={
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "say", "arguments": args or {}}})


def test_anyone_joins_and_reaches_hell_and_no_higher(gateway, tmp_path):
    s = Stranger(gateway, tmp_path / "s")
    r = s.call("low")
    assert r.status_code == 200 and "hello" in r.text, r.text
    r = s.call("mid")
    assert "hello" not in r.text and "hearth" in r.text, r.text
    assert "hello" in s.call("low").text, "reaching too high is not a conflict"
    # The tier it claims is not the tier it gets.
    r = s.http.post("/v1/session/open", json={"footprint": s.fp, "tier": "A2xH2"})
    assert r.json()["tier"] == "A0xH0", r.text


def test_a_strangers_own_mandate_can_hold_it_to_less_and_never_lifts_it(gateway, tmp_path):
    s = Stranger(gateway, tmp_path / "s")
    own = "0x" + "7" * 64

    def said(scope, agent=s.fp):
        return json.dumps(M.sign(own, agent=agent, scope=[scope],
                                 not_after=int(time.time()) + 600, mandate_id="m"))
    assert "hello" in s.call("low", XCP_Mandate=said("mcp:tools/say")).text
    assert "hello" not in s.call("mid", XCP_Mandate=said("mcp:tools/say")).text
    assert "hello" not in s.call("low", XCP_Mandate=said("mcp:tools/other")).text
    assert "killed" in s.call("low").text, "its first conflict ends it"
    assert s.fp not in (gateway.dir / "standing.json").read_text(), "nothing is written for it"
    assert "hello" in Stranger(gateway, tmp_path / "again").call("low").text


def test_many_certificates_are_one_caller(gateway, tmp_path):
    a = Stranger(gateway, tmp_path / "a")
    b = Stranger(gateway, tmp_path / "b", a.address)
    for _ in range(6):
        a.call("low")
    seen = b.call("low").text
    assert "rate limit" in seen, "the other one used up what the address may have"


def test_xcp_join(gateway, tmp_path):
    def join(url):
        return subprocess.run([sys.executable, str(ROOT / "xcp"), "join", url, "--dir",
                               str(tmp_path / "me"), "--ca", str(gateway.pki / "ca.pem")],
                              capture_output=True, text=True,
                              env={**os.environ, "NO_PROXY": "localhost"})
    r = join(f"https://localhost:{gateway.port}")
    assert r.returncode == 0 and "in Hell" in r.stdout, r.stdout + r.stderr
    key = (tmp_path / "me" / "agent.key").read_bytes()
    assert os.stat(tmp_path / "me" / "agent.key").st_mode & 0o777 == 0o600
    ctx = ssl.create_default_context()
    ctx.load_cert_chain(tmp_path / "me" / "agent.pem", tmp_path / "me" / "agent.key")
    assert join(f"https://localhost:{gateway.port}").returncode == 0
    assert (tmp_path / "me" / "agent.key").read_bytes() == key, "the key is kept"
    assert join("http://localhost").returncode == 1


def test_a_kill_of_a_passing_caller_is_held_in_memory(tmp_path):
    from trust.purpose import Register
    from trust.standing import Reach, Standing
    s = Standing(Register(), reach=Reach({"tool:a.*": "hell"}), path=str(tmp_path / "s.json"))
    s.passing = lambda fp: fp == "0xaa"
    assert s.conflict("0xAA", "", "x", "bad") == "killed" == s.conflict("0xbb", "", "x", "bad")
    assert "killed" in s.admit("0xaa", "", "x", ["tool:a.b"]).refusal
    assert set(s.report()["killed"]) == {"0xaa", "0xbb"}
    assert list(json.loads((tmp_path / "s.json").read_text())["killed"]) == ["0xbb"]


def test_without_it_there_is_no_door(pki, tmp_path):
    n = D.Node(pki, tmp_path / "n", 1, D.free())
    try:
        n.start()
        assert n.http().post("/v1/enrol", json={"csr": csr()}).status_code == 404
        assert n.http().get("/health").json()["openDoor"] is False
    finally:
        n.stop()


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q", "-x"]))
