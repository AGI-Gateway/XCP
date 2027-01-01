"""
Hostile requests sent to the running apps: oversized and malformed input, calls piling
up, and a revoked agent spelling its footprint differently.
"""
from __future__ import annotations

import asyncio
import contextlib
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import types
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.update(XCP_OTEL="0", XCP_ADMIN_TOKEN="t", XCP_POSTURE="observe")

from fastapi.responses import JSONResponse          # noqa: E402
from fastapi.testclient import TestClient           # noqa: E402

import core.gateway.xcp_gateway as g                # noqa: E402
import core.verifier.xcp_verifier as v              # noqa: E402
from protocol.http_limits import MAX_BODY, MAX_SMALL_BODY, BodyLimit  # noqa: E402
from protocol.identity import format_identity, revocation_key         # noqa: E402
from trustfirewall.limits import RateLimiter        # noqa: E402

FP = "0x" + "ab" * 32
client = TestClient(g.app, raise_server_exceptions=False)
POSTS = sorted(r.path for r in g.app.routes if "POST" in getattr(r, "methods", []))


@pytest.fixture(autouse=True)
def unmetered(monkeypatch):
    monkeypatch.setattr(g, "_LIMITS", None)
    monkeypatch.setattr(g, "_ADMIN_TOKEN", "t")


def who(fp=FP):
    return {"xcp-agent-identity": format_identity(1, 8453, fp),
            "authorization": "Bearer t"}


# ── size ───────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("path", POSTS)
def test_every_endpoint_refuses_an_oversized_body(path):
    assert client.post(path, content=b"a" * (MAX_BODY + 1)).status_code == 413


@pytest.mark.parametrize("path", ["/v1/session/open", "/v1/approvals",
                                  "/admin/revoke", "/v1/federation/peer"])
def test_small_endpoints_take_only_small_documents(path):
    assert client.post(path, content=b"a" * (MAX_SMALL_BODY + 1)).status_code == 413


def test_a_chunked_body_is_counted_as_it_arrives():
    seen = []

    async def app(scope, receive, send):
        seen.append(await receive())

    async def run():
        sent, chunks = [], [b"a" * 600_000] * 3

        async def receive():
            return {"type": "http.request", "body": chunks.pop(), "more_body": bool(chunks)}

        async def send(m):
            sent.append(m)

        await BodyLimit(app)({"type": "http", "path": "/x", "headers": []}, receive, send)
        return sent

    assert asyncio.run(run())[0]["status"] == 413
    assert not seen, "the app was given an oversized request"


def test_a_footprint_cannot_be_a_store_for_data():
    r = client.post("/v1/session/open", json={"footprint": "a" * 10_000})
    assert r.status_code == 400


def test_the_verifier_is_limited_too():
    c = TestClient(v.app)
    assert c.post("/verify", content=b"a" * (MAX_SMALL_BODY + 1)).status_code == 413


# ── shape ──────────────────────────────────────────────────────────────────
BAD = [b"{x", b"[1]", b"null", b"[" * 100_000, b"\xff\xfe",
       b'{"footprint": 5}', b'{"server": [1], "tool": {"a": 1}}',
       b'{"agentId": "z", "footprint": "0x1"}', b'{"rails": [1], "footprint": "0x1"}']


@pytest.mark.parametrize("path", POSTS)
def test_bad_input_is_the_callers_error_not_a_crash(path):
    client.post("/v1/session/open", json={"footprint": FP, "agentId": 1})
    for body in BAD:
        r = client.post(path, headers=who(), content=body)
        assert r.status_code < 500 or r.status_code in (502, 503), (path, body[:40])


# ── concurrency ────────────────────────────────────────────────────────────
def test_calls_in_flight_are_capped_and_slots_come_back(monkeypatch):
    fp = "0x" + "cd" * 32
    monkeypatch.setattr(g, "_LIMITS", RateLimiter())
    peak = [0, 0]

    async def slow(*a, **k):
        peak[0] += 1
        peak[1] = max(peak)
        await asyncio.sleep(0.2)
        peak[0] -= 1
        return JSONResponse({"ok": True})

    monkeypatch.setattr(g, "_route_mcp", slow)
    g.registry.bind(1, fp, tier="A0xH0")            # two at a time

    async def run():
        transport = httpx.ASGITransport(app=g.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://x") as c:
            call = lambda: c.post("/v1/a2t/call", headers=who(fp),
                                  json={"server": "s", "tool": "read"})
            first = await asyncio.gather(*[call() for _ in range(5)])
            return first, await call()

    first, after = asyncio.run(run())
    codes = sorted(r.status_code for r in first)
    assert peak[1] <= 2, "more calls were upstream at once than the tier allows"
    assert codes.count(429) >= 3 and 200 in codes, codes
    assert after.status_code == 200, after.text
    assert g._LIMITS.stats()["globalInflight"] == 0


def test_the_last_slot_is_given_once():
    lim = RateLimiter()
    a, b, c = (lim.try_hold(agent_key="k", tier="A0xH0") for _ in range(3))
    assert a and b and c is None
    a.__exit__()
    assert lim.try_hold(agent_key="k", tier="A0xH0")


# ── the kill switch ────────────────────────────────────────────────────────
SPELLINGS = [FP, FP.upper().replace("0X", "0x"), FP[2:], " ".join([FP[2:4], FP[4:]])]


@pytest.mark.parametrize("spelling", SPELLINGS)
def test_a_revoked_footprint_stays_revoked_however_it_is_spelled(spelling):
    r = g.LocalRegistry()
    r.revoke(FP)
    assert r.is_revoked(spelling)


def test_a_short_footprint_and_its_padded_form_are_one_session():
    assert revocation_key("0xabc") == revocation_key("0x000abc")
    assert revocation_key("not-hex") == "not-hex"


class Chain:
    """Says yes to anything, as the contract does for a live session."""
    class functions:
        @staticmethod
        def verifySession(fp):
            class Call:
                def call(self):
                    return True, 1, b"\0" * 32, b"\0" * 4
            return Call()


@pytest.mark.parametrize("spelling", SPELLINGS + [FP + "00", FP + "ff"])
def test_an_on_chain_verifier_does_not_revive_a_revoked_session(spelling, monkeypatch):
    monkeypatch.setattr(v.registry, "_contract", Chain())
    monkeypatch.setattr(v.registry, "_revoked", set())
    v._cache.clear()
    v.cached_verify(spelling)                       # cached before the revocation
    v.registry.revoke(FP)
    v.invalidate(FP)
    got = v.cached_verify(spelling)
    assert got is None or not got.valid


# ── closing a session ──────────────────────────────────────────────────────
def read(fp=FP):
    return client.post("/v1/a2t/call", headers={
        **who(fp), "xcp-mandate": json.dumps({"mandateScope": ["mcp:tools/*"],
                                              "notAfter": int(time.time()) + 600})},
        json={"server": "none", "tool": "read"}).status_code


@pytest.fixture
def enforced(monkeypatch):
    monkeypatch.setattr(g, "POSTURE", "enforce")
    monkeypatch.setattr(g, "VERIFY_URL", "")
    monkeypatch.setattr(g, "MANDATE_SIGNERS", frozenset())
    monkeypatch.setattr(g, "registry", g.LocalRegistry())


def test_a_closed_session_is_over_and_only_for_its_agent(enforced):
    other = "0x" + "cd" * 32
    start = lambda fp: client.post("/v1/session/open", json={  # noqa: E731
        "footprint": fp, "agentId": 1}).status_code
    close = lambda fp: client.post("/v1/session/close", headers=who(fp))  # noqa: E731
    assert start(FP) == start(other) == 200
    assert read() != 401 != read(other)
    assert client.post("/v1/session/close").status_code == 401, "nobody in particular"
    assert read() != 401
    assert close(FP).json() == {"closed": True}
    assert read() == 401 and read(other) != 401
    assert close(FP).status_code == 401, "there is nothing left to close"
    assert start(FP) == 200 and read() != 401, "closing is not a kill"


def test_a_session_the_registry_vouches_for_closes_here(enforced, monkeypatch):
    class Verifier:
        def __init__(self, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): pass

        def post(self, url, json=None):
            return httpx.Response(200, json={"valid": True, "agentId": 1, "ok": True})

    monkeypatch.setattr(g, "VERIFY_URL", "http://verifier")
    monkeypatch.setattr(g.httpx, "Client", Verifier)
    assert read() != 401
    assert client.post("/v1/session/close", headers=who()).json() == {"closed": True}
    assert read() == 401
    assert client.post("/v1/session/open", json={"footprint": FP, "agentId": 1}).status_code == 200
    assert read() != 401


def test_a_node_gateway_closes_the_session_of_whoever_asks():
    with node_gateway("core/gateway-ts/gateway.mjs", XCP_RATE_LIMIT="0") as (base, _):
        httpx.post(base + "/v1/session/open", json={"footprint": FP, "agentId": 1})
        call = lambda: httpx.post(base + "/v1/a2t/call", **node_call()).status_code  # noqa: E731
        assert call() != 401
        assert httpx.post(base + "/v1/session/close", json={"footprint": FP}).status_code == 401
        assert call() != 401
        assert httpx.post(base + "/v1/session/close", json={},
                          headers=node_call()["headers"]).json() == {"closed": True}
        assert call() == 401


# ── outbound fetches ───────────────────────────────────────────────────────
def test_a_redirect_is_checked_like_the_first_url(monkeypatch):
    from security.xcpsec import argfirewall as fw

    hits = []

    class Redirects(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(302 if self.path == "/spec" else 200)
            if self.path == "/spec":
                self.send_header("Location", "/internal")
            self.end_headers()

        def log_message(self, *a):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Redirects)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def guard(url):                     # stands in: first URL public, target not
        if url.endswith("/internal"):
            raise PermissionError("internal address")

    monkeypatch.setattr(fw, "ssrf_guard", guard)
    try:
        with pytest.raises(PermissionError):
            fw.guarded_urlopen(f"http://127.0.0.1:{server.server_port}/spec", 5)
        assert hits == ["/spec"], "the redirect target was requested"
    finally:
        server.shutdown()


# ── the Node gateways ──────────────────────────────────────────────────────
ROOT = Path(__file__).resolve().parents[1]
# Their one dependency is installed with `npm ci` in core/gateway-ts.
NODE = (ROOT / "core/gateway-ts/node_modules/@noble/curves").is_dir() and shutil.which("node")
GATEWAYS = {"core/gateway-ts/gateway.mjs": "XCP_PORT", "impl/node/server.mjs": "PORT"}


@contextlib.contextmanager
def slow_tool(seconds):
    """An upstream that takes its time, and remembers how many it had at once."""
    seen = {"now": 0, "peak": 0}
    lock = threading.Lock()

    class Slow(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["content-length"]))
            with lock:
                seen["now"] += 1
                seen["peak"] = max(seen["peak"], seen["now"])
            time.sleep(seconds)
            with lock:
                seen["now"] -= 1
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Slow)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/mcp", seen
    finally:
        server.shutdown()


@contextlib.contextmanager
def node_gateway(script, **env):
    if not NODE:
        if os.getenv("CI"):
            pytest.fail("node, or `npm ci` in core/gateway-ts, is missing, so the Node gateways went untested")
        pytest.skip("node, or `npm ci` in core/gateway-ts, is missing")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen([NODE, str(ROOT / script)], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            env={**os.environ, "XCP_POSTURE": "enforce",
                                 GATEWAYS[script]: str(port), **env})
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                httpx.get(base + "/health")
                break
            except httpx.TransportError:
                time.sleep(0.05)
        yield base, proc
    finally:
        proc.kill()
        proc.wait()


def node_call(tool="read"):
    mandate = {"mandateScope": ["mcp:tools/*"], "notAfter": int(time.time()) + 600}
    return dict(headers={"xcp-agent-identity": f"1;8453;{FP}",
                         "xcp-mandate": json.dumps(mandate)},
                json={"server": "s", "tool": tool})


@pytest.mark.parametrize("script", GATEWAYS)
def test_no_request_ends_a_node_gateway(script):
    with node_gateway(script, XCP_RATE_LIMIT="0", XCP_ADMIN_TOKEN="t") as (base, proc):
        opened = {"footprint": FP, "agentId": 1}
        assert httpx.post(base + "/v1/session/open", json=opened).status_code == 200
        for path in ("/v1/session/open", "/v1/session/close", "/v1/a2t/call",
                     "/v1/a2a/delegate", "/v1/t2t/pipe", "/admin/revoke"):
            for body in BAD:
                for mandate in ("null", "5", '{"notAfter": 9e9, "mandateScope": {}}',
                                '{"notAfter": 9e9, "mandateScope": [1, null]}'):
                    r = httpx.post(base + path, content=body, headers={
                        "xcp-agent-identity": f"1;8453;{FP}", "xcp-mandate": mandate,
                        "authorization": "Bearer t"})
                    assert r.status_code != 500, (path, body[:40], mandate)
        port = int(base.rsplit(":", 1)[1])
        for line in (b"GET // HTTP/1.1", b"GET http://[ HTTP/1.1"):
            with socket.create_connection(("127.0.0.1", port), 5) as c:
                c.sendall(line + b"\r\nHost: [\r\n\r\n")
                c.recv(100)
        assert proc.poll() is None, "the gateway process ended"
        assert httpx.get(base + "/health").status_code == 200


@pytest.mark.parametrize("script", GATEWAYS)
def test_a_node_gateway_says_no_to_an_oversized_body(script):
    def chunks():
        for _ in range(4):
            yield b"a" * 50_000

    with node_gateway(script, XCP_RATE_LIMIT="0") as (base, _):
        for body in (b"a" * 5_000_000, chunks()):
            assert httpx.post(base + "/v1/session/open",
                              content=body).status_code == 413
        httpx.post(base + "/v1/session/open", json={"footprint": FP, "agentId": 1})
        r = httpx.post(base + "/v1/a2t/call", content=b"a" * 100_000,
                       headers=node_call()["headers"])
        assert r.status_code == 413             # 64 KiB for this tier


def test_the_node_gateway_caps_calls_in_flight():
    with slow_tool(0.4) as (url, seen), node_gateway(
            "core/gateway-ts/gateway.mjs", XCP_UPSTREAMS=json.dumps({"s": url})) as (base, _):
        httpx.post(base + "/v1/session/open",
                   json={"footprint": FP, "agentId": 1, "tier": "A0xH1"})     # four
        with ThreadPoolExecutor(10) as pool:
            codes = sorted(r.status_code for r in pool.map(
                lambda _: httpx.post(base + "/v1/a2t/call", **node_call()), range(10)))
        assert seen["peak"] == 4 and codes == [200] * 4 + [429] * 6, (seen, codes)
        assert httpx.post(base + "/v1/a2t/call", **node_call()).status_code == 200


def test_the_second_node_gateway_counts_a_slow_upload():
    with node_gateway("impl/node/server.mjs") as (base, _):
        httpx.post(base + "/v1/session/open", json={"footprint": FP, "agentId": 1})
        port = int(base.rsplit(":", 1)[1])
        slow = []
        for _ in range(2):                      # two at a time for this tier
            c = socket.create_connection(("127.0.0.1", port), 5)
            c.sendall(f"POST /v1/a2t/call HTTP/1.1\r\nHost: x\r\nContent-Length: 50\r\n"
                      f"XCP-Agent-Identity: 1;8453;{FP}\r\n\r\n{{".encode())
            slow.append(c)
        time.sleep(0.2)
        r = httpx.post(base + "/v1/a2t/call", **node_call())
        assert r.status_code == 429 and r.json()["limit"] == "concurrency"
        for c in slow:
            c.close()
        time.sleep(0.2)
        assert httpx.post(base + "/v1/a2t/call", **node_call()).status_code == 502


# ── generated wrappers ─────────────────────────────────────────────────────
def spec(**info):
    return {"openapi": "3.0.0", "info": {"title": "T", "version": "1", **info},
            "servers": [{"url": "https://api.example.com"}],
            "paths": {"/users/{id}": {"get": {
                "operationId": "getUser", "summary": "One user \U0001f600", "parameters": [
                    {"name": "id", "in": "path", "required": True}]}}}}


def wrapper(monkeypatch, doc=None, send=None, **env):
    from connectors.wrap import wrap_openapi
    for k, val in env.items():
        monkeypatch.setenv(k, val)
    module = {"__name__": "generated", "__file__": str(ROOT / "generated" / "w.py")}
    exec(compile(wrap_openapi(doc or spec())[1], "generated", "exec"), module)
    if send:
        real = httpx.AsyncClient
        module["httpx"] = types.SimpleNamespace(AsyncClient=lambda **k: real(
            transport=httpx.MockTransport(send)))
    return module


def wrapped_call(ident="1", **arguments):
    return dict(headers={"xcp-agent-identity": f"{ident};8453;{FP}", "xcp-verified-by": "g"},
                json={"id": 1, "method": "tools/call",
                      "params": {"name": "getUser", "arguments": arguments}})


def test_a_generated_wrapper_refuses_oversized_and_misshapen_requests(monkeypatch):
    c = TestClient(wrapper(monkeypatch)["app"], raise_server_exceptions=False)
    assert c.post("/mcp", content=b"a" * (MAX_BODY + 1)).status_code == 413
    head = wrapped_call()["headers"]
    for body in (b"null", b"[1]", b'{"method": "tools/call", "params": [1]}',
                 b'{"method": "tools/call", "params": {"name": {}}}',
                 b'{"method": "tools/call", "params": {"name": "getUser", "arguments": [1]}}'):
        assert c.post("/mcp", content=body, headers=head).status_code == 400, body
    assert c.post("/mcp", json={"method": "tools/list"}).status_code == 200


def test_a_generated_wrapper_caps_calls_in_flight(monkeypatch):
    async def send(request):
        await asyncio.sleep(0.2)
        if request.url.path.endswith("boom"):
            raise httpx.ConnectError("no")
        return httpx.Response(200, json={})

    m = wrapper(monkeypatch, send=send, XCP_WRAPPER_MAX_PER_AGENT="2", XCP_WRAPPER_MAX_IN_FLIGHT="3")

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=m["app"]),
                                     base_url="http://x") as c:
            one = [c.post("/mcp", **wrapped_call("1", id="boom")) for _ in range(4)]
            two = [c.post("/mcp", **wrapped_call("2", id="a")) for _ in range(4)]
            return [r.status_code for r in await asyncio.gather(*one, *two)]

    codes = asyncio.run(run())
    assert codes[:4].count(200) == 2 and codes[4:].count(200) == 1, codes
    assert codes.count(429) == 5
    assert m["_in_flight"] == {}, "a slot was not given back"


def test_a_path_value_cannot_reach_another_endpoint(monkeypatch):
    asked = []

    def send(request):
        asked.append(request.url.raw_path)
        return httpx.Response(200, json={})

    c = TestClient(wrapper(monkeypatch, send=send)["app"])
    for value in ("../admin", "1/keys", "1?all=1", "1#x"):
        c.post("/mcp", **wrapped_call(id=value))
    assert asked == [b"/users/..%2Fadmin", b"/users/1%2Fkeys", b"/users/1%3Fall%3D1",
                     b"/users/1%23x"]
    assert c.post("/mcp", **wrapped_call(id="..")).status_code == 400
    assert len(asked) == 4


@pytest.mark.parametrize("field", ["title", "version", "contact", "server", "apiKey"])
@pytest.mark.parametrize("text", ['1")\nHACKED.append(1)\n("', "x\\\nHACKED.append(1)#",
                                  'x"""\nHACKED.append(1)\n"""', "x\u2028\\"])
def test_a_specification_cannot_write_code_into_its_wrapper(field, text):
    from connectors.wrap import wrap_openapi
    doc = spec()
    if field == "server":
        doc["servers"][0]["url"] += "/" + text
    elif field == "apiKey":
        doc["components"] = {"securitySchemes": {"k": {
            "type": "apiKey", "in": "header", "name": text}}}
    else:
        doc["info"][field] = {"url": text} if field == "contact" else text
    hacked = []
    exec(compile(wrap_openapi(doc)[1], "generated", "exec"),
         {"__name__": "generated", "__file__": str(ROOT / "g" / "w.py"), "HACKED": hacked})
    assert not hacked


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
