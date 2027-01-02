"""
The public directory, seed peers, kept bindings, and sign-in to vendors' own servers.

The last tests run real gateways over TLS and restart one of them.

    python tests/test_directory.py
"""
from __future__ import annotations

import asyncio
import http.server
import json
import os
import socket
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

from eth_account import Account                                     # noqa: E402

import test_oauth as T                                              # noqa: E402
from directory import check as C                                    # noqa: E402
from directory.book import FAILING, FORGET, LIVE, PENDING, Book, Refused, Seen  # noqa: E402
from directory.page import render                                   # noqa: E402
from federation import Federation, FederationError, NodeIdentity    # noqa: E402
from federation.peering import bindings_for, hostname, own_footprint, seeds_from  # noqa: E402
from protocol import mandate as M                                   # noqa: E402
from protocol import upstream_auth as U                             # noqa: E402
from protocol.hashing import digest                                 # noqa: E402

KEYS = ["0x" + d * 64 for d in "123"]
SPONSOR = "0x" + "5" * 64


# ── the list ──

def seen(n="1", **kw):
    return Seen(node_id="0x" + n * 64, gateway_url="https://x.example", **kw)


class World:
    """Gateways a Book can look at, and a clock."""

    def __init__(self):
        self.nodes, self.now = {}, 1_000_000

    async def check(self, domain, known):
        found = self.nodes.get(domain)
        if found is None:
            raise Refused("it could not be reached")
        if isinstance(found, Exception):
            raise found
        return found

    def book(self, founding=(), path=""):
        return Book(self.check, list(founding), str(path), clock=lambda: self.now)


def run(x):
    return asyncio.run(x)


def test_only_a_gateway_that_passes_is_listed_and_it_survives_a_restart(tmp_path):
    w, f = World(), tmp_path / "nodes.json"
    b = w.book(["a.example"], f)
    assert b.entries["a.example"].state == PENDING
    with pytest.raises(Refused, match="could not be reached"):
        run(b.join("b.example"))
    assert list(b.entries) == ["a.example"]
    w.nodes["b.example"] = seen("2", site="eu", upstreams=["github"])
    e, new = run(b.join("b.example"))
    assert new and e.state == LIVE and not e.founding
    assert run(b.join("b.example")) == (e, False)
    again = w.book(["a.example"], f)
    assert again.entries["b.example"] == e
    assert [x.domain for x in again.listed()] == ["a.example", "b.example"]


def test_one_identity_has_one_listing():
    w = World()
    w.nodes = {"a.example": seen("1"), "b.example": seen("1")}
    b = w.book()
    run(b.join("a.example"))
    with pytest.raises(Refused, match="already listed as a.example"):
        run(b.join("b.example"))


def test_two_joins_at_once_make_one_listing():
    w = World()
    w.nodes = {"a.example": seen("1"), "b.example": seen("1")}
    b = w.book()

    async def both():
        return await asyncio.gather(b.join("a.example"), b.join("b.example"),
                                    b.join("a.example"), return_exceptions=True)
    got = run(both())
    assert len(b.entries) == 1 and sum(isinstance(g, Refused) for g in got) == 1


def test_a_changed_identity_is_a_fault_and_is_not_taken_over():
    w = World()
    w.nodes["a.example"] = seen("1")
    b = w.book()
    run(b.join("a.example"))
    w.nodes["a.example"] = seen("2")
    run(b.refresh())
    e = b.entries["a.example"]
    assert e.state == FAILING and "changed" in e.problem and e.seen.node_id == "0x" + "1" * 64


def test_a_failing_gateway_is_shown_then_dropped_but_a_founding_one_stays():
    w = World()
    w.nodes = {"a.example": seen("1"), "b.example": seen("2")}
    b = w.book(["a.example"])
    run(b.join("b.example"))
    run(b.refresh())
    w.nodes = {"a.example": ValueError("x"), "b.example": ValueError("x")}
    w.now += FORGET - 1
    run(b.refresh())
    assert {e.state for e in b.entries.values()} == {FAILING} and len(b.entries) == 2
    w.now += 2
    run(b.refresh())
    assert list(b.entries) == ["a.example"]


def test_a_damaged_file_stops_the_start(tmp_path):
    (tmp_path / "n.json").write_text("[{")
    with pytest.raises(ValueError):
        World().book(path=tmp_path / "n.json")


def test_what_a_stranger_writes_stays_text():
    w = World()
    w.nodes["a.example"] = seen(operator="<script>alert(1)</script>", site='"><img src=x>',
                                upstreams=["<b>"])
    b = w.book()
    run(b.join("a.example"))
    html = render("<i>", b.listed(), 60, "<u>said</u>")
    for bad in ("<script>alert", "<img", "<b>", "<i>", "<u>"):
        assert bad not in html
    assert C._text("a\u202eb\nc\x00" + "x" * 500) == "abc" + "x" * 77 and C._text(7) == ""


@pytest.mark.parametrize("bad", ["", "localhost", "127.0.0.1", "10.0.0.1", "[::1]", "a.example:8443",
                                 "https://a.example", "a.example/x", "a b.example", "-a.example",
                                 "a..example", "user@a.example", "é.example", "x" * 64 + ".example"])
def test_only_a_bare_hostname_is_looked_at(bad):
    with pytest.raises(ValueError):
        hostname(bad)


def test_hostnames_are_tidied():
    assert hostname(" GW.Example.Org. ") == "gw.example.org"


def test_the_service(monkeypatch):
    from fastapi.testclient import TestClient
    import directory.app as A
    w = World()
    w.nodes["a.example"] = seen()
    monkeypatch.setattr(A, "BOOK", w.book())
    monkeypatch.setattr(A, "EACH", 6)
    A._asked.clear()
    with TestClient(A.app) as c:
        assert c.post("/v1/nodes", content=b"[").status_code == 400
        assert c.post("/v1/nodes", json={"domain": "127.0.0.1"}).status_code == 400
        assert c.post("/v1/nodes", json={"domain": 5}).status_code == 400
        assert c.post("/v1/nodes", json={"domain": "b.example"}).status_code == 422
        r = c.post("/v1/nodes", json={"domain": "a.example"})
        assert r.status_code == 201 and r.json()["node"]["listedNotEndorsed"]
        page = c.post("/", data={"domain": "a.example"})
        assert page.status_code == 200 and "already listed" in page.text
        assert c.post("/", data={"domain": "a.example"}).status_code == 200
        assert c.post("/v1/nodes", json={"domain": "a.example"}).status_code == 429
        got = c.get("/v1/nodes")
        assert got.headers["access-control-allow-origin"] == "*"
        assert got.json()["counts"] == {"listed": 1, "live": 1}
        assert "default-src 'none'" in c.get("/").headers["content-security-policy"]
        assert c.get("/health").json()["listed"] == 1


# ── bindings and seeds ──

def test_a_renewed_certificate_gets_the_next_number_and_a_restart_does_not(tmp_path):
    me, f = NodeIdentity.from_key(KEYS[0]), str(tmp_path / "b.json")
    one, two = "0x" + "a1" * 32, "0x" + "b2" * 32
    at = lambda fp, **k: bindings_for(me, fp, domain="a.example", path=f, **k)  # noqa: E731
    first = at(one)
    assert first.sequence == 1 and at(one).to_dict() == first.to_dict()
    second = at(two)
    assert second.sequence == 2 and second.previous.cert_footprint == one
    late = at(two, now=int(time.time()) + 80 * 86400)
    assert late.sequence == 3, "a signature that is running out is renewed"
    with pytest.raises(ValueError, match="another node identity"):
        bindings_for(NodeIdentity.from_key(KEYS[1]), one, domain="a.example", path=f)
    Path(f).write_text("{")
    with pytest.raises(ValueError):
        at(one)


def test_seeds():
    assert seeds_from("a.example, B.example=https://x:1 ,,me.example", "me.example") == [
        ("a.example", "https://a.example"), ("b.example", "https://x:1")]
    assert seeds_from("", "me.example") == []
    with pytest.raises(ValueError):
        seeds_from("https://a.example", "me.example")


def test_a_revoked_node_cannot_introduce_itself_again():
    fed = Federation("me.example", "0x" + "9" * 64)
    fed.add_verified_peer("a.example", "0x" + "Ab" * 32)
    fed.revoke("0x" + "Ab" * 32)
    for name in ("a.example", "other.example"):
        with pytest.raises(FederationError, match="revoked"):
            fed.add_verified_peer(name, "0x" + "ab" * 32)
    assert not fed.reachable()


# ── signing in to a vendor ──

UP = {"github": "https://api.example/mcp", "own": "http://10.0.0.1/mcp", "dev": "http://localhost/mcp"}


@pytest.mark.parametrize("env,why", [
    ({"XCP_UPSTREAM_AUTH": "{"}, "not JSON"),
    ({"XCP_UPSTREAM_AUTH": "[]"}, "JSON object"),
    ({"XCP_UPSTREAM_AUTH": '{"github":"basic"}'}, "not a way"),
    ({"XCP_UPSTREAM_AUTH": '{"github":["bearer"]}'}, "not a way"),
    ({"XCP_UPSTREAM_AUTH": '{"gone":"bearer"}'}, "not in XCP_UPSTREAMS"),
    ({"XCP_UPSTREAM_AUTH": '{"own":"bearer"}'}, "without TLS"),
    ({"XCP_UPSTREAM_AUTH": '{"github":"bearer"}', "XCP_SEALED_CREDENTIALS_ONLY": "1"}, "sealed"),
    ({"XCP_UPSTREAM_AUTH": '{"github":"bearer"}', "XCP_UPSTREAM_RELAY_CREDENTIAL": "k"}, "every"),
])
def test_a_sign_in_that_cannot_be_kept_stops_the_start(env, why):
    with pytest.raises(U.UpstreamAuthError, match=why):
        U.from_env(UP, env)


def test_only_the_named_server_gets_a_bearer_token():
    auth = U.from_env(UP, {"XCP_UPSTREAM_AUTH": '{"github":"bearer","dev":"bearer"}'})
    assert U.credential_headers(auth, "github", "k") == {"Authorization": "Bearer k"}
    assert U.credential_headers(auth, "github", "bearer k") == {"Authorization": "Bearer k"}
    assert U.credential_headers(auth, "own", "k") == {"XCP-Upstream-Credential": "k"}
    assert U.credential_headers(auth, "github", "") == {} == U.credential_headers({}, "x", "")


# ── running ──

class Vendor(http.server.BaseHTTPRequestHandler):
    """A tool server that knows nothing of XCP and wants a bearer token."""
    asked: list = []

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["content-length"])))
        self.asked.append(dict(self.headers))
        ok = self.headers.get("Authorization") == "Bearer caller-key"
        out = json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": {
            "content": [{"type": "text", "text": "hello"}]}} if ok else {"error": "sign in"}).encode()
        self.send_response(200 if ok else 401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")
    ca = T.cert("ca", ca=True)
    T.write(d, "ca", ca)
    for name in ("server", "renewed"):
        T.write(d, name, T.cert("localhost", ca))
    T.write(d, "agent", T.cert("agent", ca))
    return d


class Node:
    """A production gateway ending its own TLS, as on a public host."""

    def __init__(self, pki, d, i, port, **env):
        self.pki, self.port, self.domain = pki, port, f"n{i}.example"
        d.mkdir(exist_ok=True)
        self.env = {**os.environ, "ROLE": "gateway", "HOST": "127.0.0.1", "PORT": str(port),
                    "PYTHONPATH": str(ROOT), "XCP_PROFILE": "production", "XCP_SECURITY": "1",
                    "XCP_ADMIN_TOKEN": "adm", "XCP_REGISTRAR": "mtls",
                    "XCP_MANDATE_SIGNERS": Account.from_key(SPONSOR).address,
                    "XCP_TLS_CERT": str(pki / "server.pem"), "XCP_TLS_KEY": str(pki / "server.key"),
                    "XCP_CLIENT_CA_BUNDLE": str(pki / "ca.pem"), "XCP_PEER_CA_BUNDLE": str(pki / "ca.pem"),
                    "XCP_JOURNAL": str(d / "journal.jsonl"), "XCP_NODE_KEY": KEYS[i],
                    "XCP_NODE_DOMAIN": self.domain, "XCP_NODE_URL": f"https://localhost:{port}",
                    "XCP_NODE_BINDINGS": str(d / "bindings.json"), "XCP_NODE_SITE": f"site-{i}",
                    **env}
        # The production profile refuses a loopback peer, rightly. This lets these
        # processes, and nothing else, treat loopback as somewhere a peer may be.
        self.code = ("import security.xcpsec.egress as e, runpy, sys;"
                     "e._never_permitted = lambda a: False;"
                     "e.address_permitted = lambda *a, **k: True;"
                     "sys.argv = ['uvicorn', 'core.gateway.xcp_gateway:app', '--host', '127.0.0.1',"
                     f" '--port', '{port}', '--http', 'core.gateway.tls:PeerCertProtocol',"
                     " '--loop', 'core.gateway.tls:new_loop', '--ssl-certfile', sys.argv[1],"
                     " '--ssl-keyfile', sys.argv[2], '--ssl-ca-certs', sys.argv[3],"
                     " '--ssl-cert-reqs', '1']; runpy.run_module('uvicorn', run_name='__main__')")
        self.log, self.p, self.open = d / "log", None, []

    def start(self):
        e = self.env
        self.p = subprocess.Popen(
            [sys.executable, "-c", self.code, e["XCP_TLS_CERT"], e["XCP_TLS_KEY"],
             e["XCP_CLIENT_CA_BUNDLE"]], cwd=ROOT, env=e, stdout=open(self.log, "a"),
            stderr=subprocess.STDOUT)
        for _ in range(200):
            try:
                if self.http().get("/health").status_code == 200:
                    return self
            except httpx.HTTPError:
                assert self.p.poll() is None, self.log.read_text()[-3000:]
                time.sleep(0.1)
        raise AssertionError(self.log.read_text()[-3000:])

    def stop(self):
        for c in self.open:             # else the gateway waits for them to hang up
            c.close()
        self.open.clear()
        if self.p:
            self.p.terminate()
            self.p.wait(20)

    def http(self, agent=False):
        ctx = ssl.create_default_context(cafile=str(self.pki / "ca.pem"))
        if agent:
            ctx.load_cert_chain(self.pki / "agent.pem", self.pki / "agent.key")
        self.open.append(httpx.Client(base_url=f"https://localhost:{self.port}", verify=ctx,
                                      timeout=10, trust_env=False))
        return self.open[-1]

    def peers(self):
        r = self.http().get("/v1/federation/peers", headers={"Authorization": "Bearer adm"})
        return {p["domain"]: p for p in r.json()["peers"]}


def eventually(ask, what, seconds=40):
    for _ in range(seconds * 5):
        if ask():
            return
        time.sleep(0.2)
    raise AssertionError(what)


def test_gateways_find_each_other_and_again_after_a_restart_with_a_new_certificate(pki, tmp_path):
    ports = [free(), free()]
    seeds = ",".join(f"n{i}.example=https://localhost:{p}" for i, p in enumerate(ports))
    a, b = (Node(pki, tmp_path / str(i), i, p, XCP_SEED_PEERS=seeds) for i, p in enumerate(ports))
    try:
        a.start()
        b.start()
        # Each was told once about the other, by the one that started later at the latest.
        eventually(lambda: a.peers().get("n1.example") and b.peers().get("n0.example"),
                   "the two never peered")
        assert a.peers()["n1.example"]["trust"] == "verified", "a seed gets no extra trust"
        assert b.http().get("/.well-known/xcp-node.json").json()["seed_peers"] == ["n0.example"]
        b.stop()
        b.env.update(XCP_TLS_CERT=str(pki / "renewed.pem"), XCP_TLS_KEY=str(pki / "renewed.key"))
        b.start()
        rec = b.http().get("/.well-known/xcp-node.json").json()
        assert rec["bindings"]["current"]["sequence"] == 2
        assert rec["bindings"]["previous"]["sequence"] == 1
        eventually(lambda: a.peers()["n1.example"]["sequence"] == 2 and b.peers(),
                   "the renewal was not noticed")
    finally:
        a.stop()
        b.stop()


def test_the_directory_checks_a_real_gateway(pki, tmp_path, monkeypatch):
    import security.xcpsec.egress as E
    port = free()
    n = Node(pki, tmp_path / "n", 0, port, XCP_NODE_DOMAIN="localhost")
    url = f"https://localhost:{port}"
    try:
        n.start()
        with pytest.raises(Refused, match="may not be visited"):
            run(C.inspect("localhost", url))
        monkeypatch.setattr(E, "address_permitted", lambda *a, **k: True)
        monkeypatch.setattr(E, "_never_permitted", lambda a: False)
        with pytest.raises(Refused, match="could not be reached"):
            run(C.inspect("localhost", url))                # a certificate nobody here trusts
        monkeypatch.setenv("XCP_PEER_CA_BUNDLE", str(pki / "ca.pem"))
        s = run(C.inspect("localhost", url))
        assert s.node_id == NodeIdentity.from_key(KEYS[0]).node_id
        assert (s.site, s.posture, s.registrar, s.purposes) == ("site-0", "enforce", "mtls", False)
        with pytest.raises(Refused, match="did not verify"):
            run(C.inspect("other.example", url))
        with pytest.raises(Refused, match="older"):
            run(C.inspect("localhost", url, known_sequence=5))
    finally:
        n.stop()


def test_a_caller_signs_in_to_a_vendor_with_its_own_key(pki, tmp_path):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Vendor)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    n = Node(pki, tmp_path / "n", 0, free(), XCP_UPSTREAM_AUTH='{"vendor":"bearer"}',
             XCP_UPSTREAMS=json.dumps({"vendor": f"http://127.0.0.1:{srv.server_port}/mcp"}))
    try:
        n.start()
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding
        fp = digest(x509.load_pem_x509_certificate(
            (pki / "agent.pem").read_bytes()).public_bytes(Encoding.DER))
        h = {"XCP-Agent-Identity": f"7;8453;{fp}", "XCP-Upstream-Audience": "vendor",
             "XCP-Mandate": json.dumps(M.sign(SPONSOR, agent=fp, scope=["mcp:tools/*"],
                                              not_after=int(time.time()) + 60, mandate_id="m"))}
        c = n.http(agent=True)
        assert c.post("/v1/session/open", json={"footprint": fp, "agentId": 7,
                                                "tier": "A1xH0"}).status_code == 200
        call = lambda **k: c.post("/v1/a2t/call", json={       # noqa: E731
            "server": "vendor", "tool": "hi", "arguments": {}}, headers={**h, **k})
        r = call(**{"XCP-Upstream-Credential": "caller-key"})
        assert r.status_code == 200 and "hello" in r.text, r.text
        assert not any("xcp-upstream-credential" in {k.lower() for k in a} for a in Vendor.asked)
        Vendor.asked.clear()
        # The gateway's own Authorization header is not the vendor's business.
        call(Authorization="Bearer for-the-gateway")
        assert Vendor.asked and not any("Authorization" in a for a in Vendor.asked)
        import base64
        sealed = base64.urlsafe_b64encode(json.dumps(
            {"v": 1, "epk": "a", "n": "b", "ct": "c"}).encode()).decode()
        assert call(**{"XCP-Upstream-Credential": sealed}).status_code == 400
        # Turned away by the vendor, a caller is told what to do about it.
        mcp = lambda at, method, **p: c.post(at, headers=h, json={   # noqa: E731
            "jsonrpc": "2.0", "id": 1, "method": method, "params": p})
        for r in (mcp("/mcp/vendor", "tools/call", name="hi", arguments={}),
                  mcp("/mcp/vendor", "tools/list"), call()):
            assert "needs a key of your own" in r.text, r.text
        r = call(**{"XCP-Upstream-Credential": "a-wrong-key"})
        assert "did not accept the key" in r.text and "a-wrong-key" not in r.text
        assert "caller-key" not in n.log.read_text()
    finally:
        n.stop()
        srv.shutdown()


# ── names, and what programs read ──

def test_a_gateway_gets_a_name_made_from_its_own_and_loses_it_with_its_listing(tmp_path):
    w = World()
    for i, d in enumerate(("gw.acme.example", "gw-acme.example", "xn--caf-dma.example", "x.dir.example",
                           "a" * 60 + ".example")):
        w.nodes[d] = seen("abcde"[i])
    b = Book(w.check, [], str(tmp_path / "n.json"), clock=lambda: w.now, base="dir.example")
    for d in w.nodes:
        run(b.join(d))
    names = {e.domain: e.name for e in b.listed()}
    assert names["gw.acme.example"] == "gw-acme-example"
    assert names["gw-acme.example"].startswith("gw-acme-example-"), "two domains, two names"
    assert names["x.dir.example"] == "", "it has one already"
    for n in filter(None, names.values()):
        assert len(n) <= 63 and "-" in n and n[2:4] != "--" and not n.endswith("-")
    assert b.entries["gw.acme.example"].public("dir.example")["address"] == \
        "https://gw-acme-example.dir.example"
    assert "www\ngw-acme-example\n" in (tmp_path / "n.json.names").read_text()
    again = Book(w.check, [], str(tmp_path / "n.json"), clock=lambda: w.now, base="dir.example")
    assert {e.domain: e.name for e in again.listed()} == names
    del w.nodes["gw.acme.example"]
    w.now += 8 * 86400
    run(again.refresh())
    assert again.named("gw-acme-example") is None
    assert "gw-acme-example\n" not in (tmp_path / "n.json.names").read_text()


@pytest.fixture
def service(monkeypatch):
    from fastapi.testclient import TestClient
    import directory.app as A
    w = World()
    w.nodes["gw.acme.example"] = seen(upstreams=["github"], purposes=True, site="[x](http://evil) | y")
    b = Book(w.check, [], clock=lambda: w.now, base="dir.example")
    run(b.join("gw.acme.example"))
    monkeypatch.setattr(A, "BOOK", b)
    monkeypatch.setattr(A, "URL", "https://dir.example")
    A._asked.clear()
    with TestClient(A.app, base_url="https://dir.example", follow_redirects=False) as c:
        b.entries["gw.acme.example"].state = "live"
        yield c, b, w


def test_a_name_leads_to_its_gateway_and_nowhere_else(service):
    c, b, _ = service
    at = {"host": "gw-acme-example.dir.example"}
    r = c.post("/mcp/github?a=1&b=%2F", headers=at, content=b"{}")
    assert r.status_code == 307 and r.headers["location"] == "https://gw.acme.example/mcp/github?a=1&b=%2F"
    assert c.get("https://dir.example//evil.example/x", headers=at).headers["location"] == \
        "https://gw.acme.example/evil.example/x"
    assert c.get("/", headers={"host": "www.dir.example"}).headers["location"] == "https://dir.example/"
    assert c.get("/", headers={"host": "paypal.dir.example"}).status_code == 404
    b.entries["gw.acme.example"].state = "failing"
    assert c.get("/", headers=at).status_code == 503
    assert c.get("/", headers={"host": "dir.example"}).status_code == 200


def test_programs_can_read_it(service):
    c, _, _ = service
    page = c.get("/", headers={"accept": "text/html,*/*"})
    assert "<!doctype html>" in page.text and 'rel="api-catalog"' in page.headers["link"]
    assert "gw-acme-example.dir.example" in page.text and "xcp gateway --domain" in page.text.replace("/bin/", " ")
    md = c.get("/", headers={"accept": "text/markdown"})
    assert md.headers["content-type"].startswith("text/markdown") and md.text == c.get("/index.md").text
    assert "https://gw.acme.example | live" in md.text and "[x](" not in md.text
    assert c.get("/", headers={"accept": "application/json"}).json()["counts"]["live"] == 1
    assert c.get("/v1/nodes").json()["nodes"][0]["tiers"] == ["hell", "hearth"]
    assert "https://dir.example/mcp" in c.get("/llms.txt").text
    assert "- https://gw.acme.example (tiers: hell, hearth)\n" in c.get("/llms.txt").text
    links = c.get("/.well-known/api-catalog").json()["linkset"][0]
    for kind in ("service-desc", "service-doc", "status"):
        for link in links[kind]:
            r = c.get(link["href"], headers={"accept": "text/html"})
            assert r.status_code == 200 and r.headers["content-type"].startswith(link["type"])
    for e in c.get("/.well-known/ai-catalog.json").json()["entries"]:
        assert c.get(e["url"]).headers["content-type"] == e["type"] and 2 <= len(e["representativeQueries"]) <= 5
    card = c.get("/mcp/server-card").json()
    assert card["name"] == "example.dir/directory" and len(card["description"]) <= 100
    api = c.get("/openapi.json").json()
    for path, ways in api["paths"].items():
        for way in ways:
            r = c.request(way, path, json={"domain": "127.0.0.1"} if way == "post" else None)
            assert str(r.status_code) in ways[way]["responses"]


def test_the_tab_has_a_logo(service):
    c, _, _ = service
    page = c.get("/", headers={"accept": "text/html"})
    assert "img-src 'self'" in page.headers["content-security-policy"]
    for path, kind, start in (("/favicon.ico", "image/x-icon", b"\0\0\1\0"), ("/icon.png", "image/png", b"\x89PNG")):
        assert f'href="{path}"' in page.text
        r = c.get(path)
        assert r.status_code == 200 and r.headers["content-type"] == kind and r.content.startswith(start)
        assert c.head(path).status_code == 200


def test_it_links_to_the_documentation(service):
    c, _, _ = service
    site = "https://agi-gateway.github.io/XCP/"
    assert f'<a href="{site}">Documentation</a>' in c.get("/", headers={"Accept": "text/html"}).text
    assert f"[Documentation]({site})" in c.get("/llms.txt").text


def test_it_links_to_its_privacy_notice(service, monkeypatch):
    import directory.app as A
    c, _, _ = service
    html = {"accept": "text/html"}
    assert "Privacy notice" not in c.get("/", headers=html).text + c.get("/index.md").text
    monkeypatch.setattr(A, "PRIVACY", "https://dir.example/privacy?a=1&b=2")
    assert '<a href="https://dir.example/privacy?a=1&amp;b=2">' in c.get("/", headers=html).text
    assert '<a href="https://dir.example/privacy' in c.post("/", data={"domain": "127.0.0.1"}).text
    for path in ("/index.md", "/llms.txt"):
        assert "https://dir.example/privacy?a=1&b=2\n" in c.get(path).text


@pytest.mark.parametrize("url", ["http://a.example/p", "javascript:alert(1)", "https://", "a.example/p",
                                 "https://a.example/\x1b[2J", "https://u@a.example/", "https://a.example/ b"])
def test_a_notice_that_is_not_a_plain_https_address_stops_the_start(url):
    from protocol.notice import is_notice, privacy_notice
    assert not is_notice(url) and privacy_notice({}) == ""
    with pytest.raises(RuntimeError):
        privacy_notice({"XCP_PRIVACY_NOTICE": url})
    assert privacy_notice({"XCP_PRIVACY_NOTICE": "https://a.example/p"}) == "https://a.example/p"


def test_the_mcp_server_is_open_and_only_lists_what_passes(service):
    c, b, w = service

    def ask(method, **params):
        r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
                   headers={"origin": "https://any.example"})
        assert r.headers["access-control-allow-origin"] == "*"
        return r.json()

    def call(tool, **a):
        r = ask("tools/call", name=tool, arguments=a)["result"]
        return r["isError"], r["content"][0]["text"], r.get("structuredContent")
    hello = ask("initialize", protocolVersion="2025-11-25", capabilities={}, clientInfo={})
    assert hello["result"]["serverInfo"]["name"] == "example.dir/directory"
    modern = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
              "io.modelcontextprotocol/clientCapabilities": {}}
    r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": modern}},
               headers={"mcp-protocol-version": "2026-07-28", "mcp-method": "tools/list"})
    tools = [t["name"] for t in r.json()["result"]["tools"]]
    assert tools == ["list_gateways", "how_to_use_a_gateway", "how_to_run_a_gateway", "add_gateway"]
    assert c.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}).status_code == 202
    assert c.post("/mcp", content=b"[").status_code == 400 and c.get("/mcp").status_code == 405
    assert c.options("/mcp").status_code == 204
    wrong, text, more = call("list_gateways", integration="GitHub", tier="hearth")
    assert not wrong and "gw.acme.example" in text and "[x](" not in text
    assert more["gateways"][0]["address"] == "https://gw-acme-example.dir.example"
    assert call("list_gateways", tier="heaven")[1] == "No gateway matches."
    assert "xcp join https://gw.acme.example" in call("how_to_use_a_gateway")[1]
    assert call("how_to_use_a_gateway", gateway="evil.example; rm -rf /")[0]
    assert "npx" in call("how_to_run_a_gateway", package="npm")[1]
    assert "npx" not in call("how_to_run_a_gateway", package="pypi")[1]
    for bad in ({"tier": "x"}, {"tier": 1}, {"other": "x"}):
        assert call("list_gateways", **bad)[0]
    assert call("add_gateway")[0] and call("add_gateway", domain="127.0.0.1")[0]
    w.nodes["new.example"] = seen("7")
    wrong, text, _ = call("add_gateway", domain="new.example")
    assert not wrong and "new-example.dir.example" in text and "new.example" in b.entries
    assert "a few minutes" in text and "a few minutes" not in call("add_gateway", domain="new.example")[1]
    assert call("no_such_tool")[0]
    for _ in range(6):
        last = call("add_gateway", domain="new.example")
    assert last[0] and "too many" in last[1], "the same allowance as the form"


def test_each_name_shows_its_own_certificate(tmp_path):
    import test_oauth as T
    from cryptography import x509
    T.write(tmp_path, "own", T.cert("dir.example"))
    (tmp_path / "names/gw-acme-example").mkdir(parents=True)

    def give(name):
        T.write(tmp_path, "n", T.cert(name))
        for a, z in (("pem", "cert.pem"), ("key", "key.pem")):
            (tmp_path / f"n.{a}").replace(tmp_path / "names/gw-acme-example" / z)
    give("gw-acme-example.dir.example")
    port = free()
    p = subprocess.Popen([sys.executable, "-m", "directory.serve", "127.0.0.1", str(port)], cwd=ROOT, env={
        **os.environ, "XCP_DIRECTORY_DOMAIN": "dir.example",
        "XCP_DIRECTORY_NODES": "", "XCP_TLS_CERT": str(tmp_path / "own.pem"),
        "XCP_TLS_KEY": str(tmp_path / "own.key"), "XCP_DIRECTORY_NAME_CERTS": str(tmp_path / "names")},
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def shown(name):
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        try:
            with socket.create_connection(("127.0.0.1", port), 3) as s, \
                    ctx.wrap_socket(s, server_hostname=name) as t:
                der = t.getpeercert(True)
        except OSError:
            return None
        return x509.load_der_x509_certificate(der).subject.rfc4514_string()
    try:
        eventually(lambda: shown("dir.example"), "it did not start", 20)
        assert "gw-acme-example" in shown("gw-acme-example.dir.example")
        for other in ("dir.example", "nobody.dir.example", "a.b.dir.example", "evil.example"):
            assert "CN=dir.example" in shown(other), other
        time.sleep(0.02)
        give("renewed.dir.example")
        assert "renewed" in shown("gw-acme-example.dir.example"), "a new one needs no restart"
    finally:
        p.terminate()
        p.wait(20)


# ── one command for a gateway ──

def test_xcp_gateway_runs_a_public_gateway_and_keeps_its_identity(pki, tmp_path):
    port, state = free(), tmp_path / "state"

    def start(*more):
        return subprocess.Popen(
            [sys.executable, "-m", "cli.xcp.main", "gateway", "--domain", "gw.example.org", "--cert",
             str(pki / "server.pem"), "--key", str(pki / "server.key"), "--peers", "", "--host", "127.0.0.1",
             "--port", str(port), "--state", str(state), *more], cwd=ROOT, text=True,
            env={**os.environ, "XCP_PROFILE": "development",
                 "XCP_NODE_OPERATOR": "Acme"}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    p = start()
    assert p.wait(30) == 1 and "say who may come in" in p.stdout.read()
    c, ids = httpx.Client(base_url=f"https://localhost:{port}", trust_env=False, timeout=5,
                          verify=ssl.create_default_context(cafile=str(pki / "ca.pem"))), []

    def health():
        assert p.poll() is None, p.stdout.read()[-2000:]
        try:
            return c.get("/health").json()
        except httpx.HTTPError:
            return None
    for _ in range(2):
        p = start("--open", "--vendors", "github,notion")
        try:
            eventually(health, "it did not start", 20)
            h = health()
            assert h["openDoor"]["hell"] == "anyone" and h["posture"] == "enforce"
            assert sorted(h["upstreams"]) == ["github", "notion"]
            rec = c.get("/.well-known/xcp-node.json").json()
            assert rec["domain"] == "gw.example.org" and rec["operator"] == "Acme"
            ids.append(rec["node_id"])
        finally:
            c.close()
            p.terminate()
            p.wait(20)
        c = httpx.Client(base_url=c.base_url, trust_env=False, timeout=5,
                         verify=ssl.create_default_context(cafile=str(pki / "ca.pem")))
    assert ids[0] == ids[1], "a restart is the same node"
    assert (state / "node.key").stat().st_mode & 0o077 == 0
    assert json.loads((state / "reach.json").read_text()) == {"tool:github.*": "hell",
                                                               "tool:notion.*": "hearth"}


def test_it_offers_what_the_aws_example_offers():
    from ops import run_gateway as R
    d = ROOT / "deploy/aws/examples/public-gateway"
    env = dict(x.split("=", 1) for x in (d / "node.env").read_text().splitlines()
               if x and not x.startswith("#"))
    assert json.loads(env["XCP_UPSTREAMS"]) == {k: v[0] for k, v in R.VENDORS.items()}
    assert json.loads(env["XCP_IDENTITY_PROVIDERS"]) == R.PROVIDERS
    assert json.loads((d / "reach.json").read_text()) == {f"tool:{k}.*": v[1] for k, v in R.VENDORS.items()}


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
