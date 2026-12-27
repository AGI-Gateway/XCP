"""
The standard MCP endpoint, and tool servers of every kind behind the gateway.

The official SDK is used on both sides where it is installed. The rest runs without it.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import pathlib
import socket
import subprocess
import sys
import time

import httpx
import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import policy  # noqa: E402
from protocol import mandate as M  # noqa: E402
from protocol import mcp_client as C  # noqa: E402
from protocol import mcp_front as F  # noqa: E402

SPONSOR, HUMAN = "0x" + "51" * 32, "0x" + "52" * 32
A, Z = "0x" + "a1" * 32, "0x" + "b2" * 32
URL = "http://up/mcp"


class R:
    def __init__(self, status=200, body=None, **headers):
        self.status_code = status
        self.content = body if isinstance(body, bytes) else json.dumps(body or {}).encode()
        self.headers = {"content-type": "application/json",
                        **{k.replace("_", "-"): v for k, v in headers.items()}}


def ok(m, result):
    return R(200, {"jsonrpc": "2.0", "id": m["id"], "result": result})


def err(m, code, status=400):
    return R(status, {"jsonrpc": "2.0", "id": m["id"], "error": {"code": code, "message": "x"}})


SCHEMA = {"type": "object", "properties": {
    "region": {"type": "string", "x-mcp-header": "Region"},
    "deep": {"type": "object", "properties": {"n": {"type": "integer", "x-mcp-header": "N"}}},
    "q": {"type": "string"}}}
TOOLS = [{"name": "read", "description": "Read a record", "inputSchema": SCHEMA},
         {"name": "pay", "description": "Pay", "inputSchema": {"type": "object"}}]


class Server:
    """A tool server as strict as the specification allows, of one kind."""

    def __init__(self, kind):
        self.kind, self.log, self.ran, self.live = kind, [], [], set()
        self.sse = False

    async def post(self, url, json=None, headers=None):             # noqa: A002
        m, h = json, {k.lower(): v for k, v in headers.items()}
        self.log.append((m["method"], h, m))
        assert "application/json" in h["accept"] and "text/event-stream" in h["accept"]
        return getattr(self, self.kind)(m, h)

    def do(self, m, h):
        if m["method"] == "tools/list":
            return ok(m, {"tools": TOOLS})
        if m["method"] == "tools/call":
            self.ran.append((h.get("mcp-session-id"), m["params"]["arguments"]))
            r = ok(m, {"content": [{"type": "text", "text": "done"}]})
            if self.sse:
                note = {"jsonrpc": "2.0", "method": "notifications/progress", "params": {}}
                r = R(200, b": hi\r\n\r\nevent: message\r\ndata: " + json.dumps(note).encode()
                      + b"\r\n\r\nid: 1\r\nevent: message\r\ndata: " + r.content + b"\r\n\r\n",
                      content_type="text/event-stream")
            return r
        return err(m, -32601, 404)

    def plain(self, m, h):
        return self.do(m, h)

    def modern(self, m, h):
        meta = m.get("params", {}).get("_meta", {})
        if meta.get(C.V_VERSION) != C.MODERN or C.V_CAPS not in meta:
            return err(m, -32602)
        if h.get("mcp-method") != m["method"] or h["mcp-protocol-version"] != C.MODERN:
            return err(m, C.HEADER_MISMATCH)
        if m["method"] == "server/discover":
            return ok(m, {"supportedVersions": [C.MODERN], "capabilities": {}})
        if m["method"] == "tools/call":
            if C.header_text(h.get("mcp-name")) != m["params"]["name"]:
                return err(m, C.HEADER_MISMATCH)
            want = C.param_headers(SCHEMA, m["params"]["arguments"])
            if any(h.get(k.lower()) != v for k, v in want.items()):
                return err(m, C.HEADER_MISMATCH)
        return self.do(m, h)

    def legacy(self, m, h):
        if m["method"] == "initialize":
            sid = f"s{len(self.log)}"
            self.live.add(sid)
            return R(200, {"jsonrpc": "2.0", "id": m["id"], "result": {
                "protocolVersion": "2025-06-18", "capabilities": {}}}, mcp_session_id=sid)
        if h.get("mcp-session-id") not in self.live:
            return err(m, -32000, 404) if "id" in m else R(400)
        if "id" not in m:
            return R(202, b"")
        assert h["mcp-protocol-version"] == "2025-06-18"
        ids = [x[2]["id"] for x in self.log[:-1] if x[1].get("mcp-session-id")
               == h["mcp-session-id"] and "id" in x[2]]
        assert m["id"] not in ids, "a request id was used twice in one session"
        return self.do(m, h)


def call(up, s, args=None, tool="read", who="a", **headers):
    r = asyncio.run(up.request(s, URL, "tools/call", {"name": tool, "arguments": args or {}},
                               who=who, headers=headers))
    return r.status_code, json.loads(r.content)


# ── tool servers ──

@pytest.mark.parametrize("kind", ["plain", "modern", "legacy"])
@pytest.mark.parametrize("sse", [False, True])
def test_every_kind_of_server_runs_a_call_once(kind, sse):
    s, up = Server(kind), C.McpUpstreams()
    s.sse = sse
    for n in (1, 2, 3):
        status, d = call(up, s, {"region": "Zürich", "deep": {"n": 7}, "q": str(n)})
        assert status == 200 and d["id"] == 1 and d["result"]["content"][0]["text"] == "done"
        assert len(s.ran) == n
    asked = [x[0] for x in s.log if x[0] in ("server/discover", "initialize")]
    assert asked.count("server/discover") == 1, "it is asked once what it speaks"


def test_a_retry_key_travels_with_the_call_and_nothing_else():
    for kind in ("plain", "modern", "legacy"):
        s = Server(kind)
        call(C.McpUpstreams(), s, {"region": "x"}, **{"Idempotency-Key": "k", "X": "1"})
        for method, h, _ in s.log:
            assert ("idempotency-key" in h) == (method == "tools/call"), (kind, method)
            assert h["x"] == "1"


def test_agents_do_not_share_a_session_and_a_lost_one_is_replaced():
    s, up = Server("legacy"), C.McpUpstreams()
    for who in ("a", "b", "a"):
        call(up, s, who=who)
    first, other, again = (x[0] for x in s.ran)
    assert first == again != other
    s.live.clear()                                      # the server restarted
    assert call(up, s, who="a")[0] == 200 and len(s.ran) == 4


def test_a_call_whose_fate_is_unknown_is_never_sent_again():
    s, up = Server("legacy"), C.McpUpstreams()
    call(up, s)
    sent = []

    async def broken(url, json=None, headers=None):     # noqa: A002
        sent.append(json["method"])
        raise httpx.ReadTimeout("slow")
    s.post = broken
    with pytest.raises(httpx.ReadTimeout):
        call(up, s)
    assert sent == ["tools/call"]


@pytest.mark.parametrize("answer", [httpx.ConnectError("x"), R(503)])
def test_a_server_that_cannot_be_asked_was_never_sent_the_call(answer):
    class Down:
        said = []

        async def post(self, url, json=None, headers=None):     # noqa: A002
            Down.said.append(json["method"])
            if isinstance(answer, Exception):
                raise answer
            return answer
    up = C.McpUpstreams()
    with pytest.raises(C.NotSent):
        call(up, Down())
    assert "tools/call" not in Down.said
    s = Server("modern")                                # and it is asked again next time
    assert call(up, s)[0] == 200


def test_a_refusal_says_nothing_about_what_a_server_speaks():
    s, up = Server("legacy"), C.McpUpstreams()
    real = s.post

    async def locked(url, json=None, headers=None):     # noqa: A002
        return R(401, {"error": "who are you"})
    s.post = locked
    assert call(up, s)[0] == 401
    s.post = real
    assert call(up, s)[0] == 200 and s.ran[0][0], "the handshake was not skipped"


def test_a_stream_without_an_answer_is_not_an_answer():
    s = Server("plain")

    async def post(url, json=None, headers=None):       # noqa: A002
        if json["method"] != "tools/call":
            return R(404)
        return R(200, b'data: {"jsonrpc":"2.0","method":"x"}\n\n',
                 content_type="text/event-stream")
    s.post = post
    with pytest.raises(ValueError):
        call(C.McpUpstreams(), s)


@pytest.mark.parametrize("text", ["us-west1", "Hello, 世界", " padded ", "a\nb", "",
                                  "=?base64?literal?="])
def test_header_values_come_back_as_they_went(text):
    v = C.header_value(text)
    assert v.isascii() and "\n" not in v and C.header_text(v) == text
    assert C.header_text("=?base64?!!?=") is None and C.header_text(None) is None


# ── the connection to them ──

@pytest.fixture(params=["auto", "httpx"])
def wire(request, monkeypatch):
    from protocol import upstream_http as U
    monkeypatch.setenv("XCP_UPSTREAM_CLIENT", request.param)
    monkeypatch.setattr(U, "READ", 0.5)
    monkeypatch.setattr(U, "CONNECT", 0.5)
    return U.client


def talk(make, reply, n=1):
    """`n` posts to a server that reads each request and answers with raw bytes."""
    seen = []

    async def go():
        async def serve(r, w):
            with contextlib.suppress(asyncio.IncompleteReadError, ConnectionError):
                while True:
                    head = await r.readuntil(b"\r\n\r\n")
                    size = int(head.lower().split(b"content-length: ")[1].split(b"\r\n")[0])
                    seen.append((head, await r.readexactly(size)))
                    if reply is None:
                        await asyncio.sleep(5)
                    w.write(reply or b"")
                    await w.drain()
                    if not reply:
                        w.close()
                        return
        s = await asyncio.start_server(serve, "127.0.0.1", 0)
        port, c = s.sockets[0].getsockname()[1], make()
        try:
            return [await c.post(f"http://localhost:{port}/mcp", json={"a": "é"},
                                 headers={"X-A": "1"}) for _ in range(n)]
        finally:
            await c.aclose()
            s.close()
    try:
        return asyncio.run(go()), seen
    except Exception as e:                              # noqa: BLE001
        return e, seen


def test_whether_a_call_left_is_told_apart(wire):
    """What the brakes do with a budget rests on this."""
    import core.gateway.xcp_gateway as g
    got, seen = talk(wire, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n"
                           b"content-type: application/json\r\n\r\n{}")
    assert (got[0].status_code, got[0].content) == (200, b"{}")
    assert got[0].headers["Content-Type"] == "application/json"
    assert json.loads(seen[0][1]) == {"a": "é"} and b"x-a: 1" in seen[0][0].lower()
    for reply in (None, b""):                           # never answers, hangs up
        e, seen = talk(wire, reply)
        assert isinstance(e, httpx.TransportError) and not isinstance(e, g._NEVER_SENT), e
        assert len(seen) == 1, "it was sent again"

    async def dead():
        c = wire()
        try:
            await c.post(f"http://127.0.0.1:{free()}/", json={})
        finally:
            await c.aclose()
    with pytest.raises(g._NEVER_SENT):
        asyncio.run(dead())


def test_nothing_is_followed_or_remembered(wire):
    got, seen = talk(wire, b"HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:1/\r\n"
                           b"content-length: 0\r\n\r\n")
    assert got[0].status_code == 302 and len(seen) == 1


def test_one_agents_cookie_is_not_sent_for_the_next(wire):
    _, seen = talk(wire, b"HTTP/1.1 200 OK\r\nset-cookie: who=a\r\n"
                                b"content-length: 0\r\n\r\n", n=2)
    assert len(seen) == 2 and b"who=a" not in seen[1][0]


# ── what a client says ──

def say(method, params=None, rid=1, version=C.MODERN, **headers):
    params = dict(params or {})
    h = {"accept": "application/json, text/event-stream"}
    if version == C.MODERN:
        params["_meta"] = {C.V_VERSION: version, C.V_CAPS: {}, **params.get("_meta", {})}
        h.update({"mcp-protocol-version": version, "mcp-method": method})
        if method in C.NAMED:
            h["mcp-name"] = C.header_value(str(params.get(C.NAMED[method])))
    elif version:
        h["mcp-protocol-version"] = version
    h.update({k.replace("_", "-"): v for k, v in headers.items()})
    body = {"jsonrpc": "2.0", "method": method, "params": params}
    if rid is not None:
        body["id"] = rid
    return {k: v for k, v in h.items() if v is not None}, body


@pytest.mark.parametrize("change,code", [
    ({"mcp-name": "pay"}, C.HEADER_MISMATCH), ({"mcp-name": None}, C.HEADER_MISMATCH),
    ({"mcp-method": "tools/list"}, C.HEADER_MISMATCH), ({"mcp-method": None}, C.HEADER_MISMATCH),
    ({"mcp-protocol-version": None}, C.HEADER_MISMATCH),
    ({"mcp-protocol-version": "2025-06-18"}, C.HEADER_MISMATCH),
    ({"mcp-name": "=?base64?%%?="}, C.HEADER_MISMATCH), ({"accept": "text/html"}, -32600)])
def test_headers_that_tell_another_story_are_refused(change, code):
    h, body = say("tools/call", {"name": "read"})
    assert F.read(h.items(), body).params["name"] == "read"
    h = {k: v for k, v in {**h, **change}.items() if v is not None}
    with pytest.raises(F.Refused) as e:
        F.read(h.items(), body)
    assert e.value.code == code


def test_odd_messages_are_refused():
    h, body = say("tools/call", {"name": "read"}, version="2025-06-18")
    assert not F.read(h.items(), body).modern
    for extra in ([("Mcp-Name", "pay")], [("Mcp-Method", "ping")],
                  [("Mcp-Protocol-Version", "2025-06-18")]):    # the last one twice
        with pytest.raises(F.Refused):
            F.read([*h.items(), *extra], body)
    for bad in ({"id": True}, {"id": [1]}, {"jsonrpc": "1.0"}, {"method": 3}, {"params": [1]},
                {"params": {"_meta": {F.RETRY_KEY: 5}}}):
        with pytest.raises(F.Refused):
            F.read(h.items(), {**body, **bad})
    h, body = say("tools/list", version="2027-01-01")
    with pytest.raises(F.Refused) as e:
        F.read(h.items(), body)
    assert e.value.code == C.UNSUPPORTED_VERSION and C.MODERN in e.value.data["supported"]


# ── through the gateway ──

@pytest.fixture
def gw(monkeypatch):
    from starlette.testclient import TestClient

    import core.gateway.xcp_gateway as g
    from trust import brakes as B
    for k, v in {"_LIMITS": None, "VERIFY_URL": "", "POSTURE": "enforce", "_STANDING": None,
                 "MANDATE_SIGNERS": frozenset({M_addr(SPONSOR)}), "_PINS": None,
                 "registry": g.LocalRegistry(), "UPSTREAMS": {"s": URL}, "PRODUCTION": False,
                 "_policy_eval": policy.evaluate, "_PReq": policy.Request,
                 "_BRAKES": B.Brakes(audience="gw"), "_MCP": C.McpUpstreams(),
                 "_POLICY": policy.parse_text("* MAY mcp:tools/read [reversible]\n"
                                              "* MAY mcp:tools/pay up to 60 USD in cents "
                                              "[reversible]")}.items():
        monkeypatch.setattr(g, k, v, raising=False)
    s = Server("modern")
    monkeypatch.setattr(g, "_upstream_client", lambda: s)
    c = TestClient(g.app)
    c.mod, c.up = g, s

    def go(method="tools/call", params=None, scopes=("*",), fp=A, path="/mcp", rid=1,
           version=C.MODERN, **headers):
        if method == "tools/call" and params is None:
            params = {"name": "read", "arguments": {}}
        h, body = say(method, params, rid, version, **headers)
        h["XCP-Agent-Identity"] = f"7;8453;{fp}"
        if scopes:
            h["XCP-Mandate"] = json.dumps(M.sign(
                SPONSOR, agent=fp, scope=list(scopes), not_after=int(time.time()) + 60,
                mandate_id="m"))
        return c.post(path, json=body, headers=h)
    c.go = go
    return c


def M_addr(key):
    from eth_account import Account
    return Account.from_key(key).address.lower()


def test_a_client_that_knows_only_mcp_gets_its_tools(gw):
    r = gw.go("server/discover").json()["result"]
    assert C.MODERN in r["supportedVersions"] and r["resultType"] == "complete"
    r = gw.go("tools/list").json()["result"]
    assert [t["name"] for t in r["tools"]] == ["read", "pay"] and r["cacheScope"] == "private"
    r = gw.go(rid="x-1")
    assert r.status_code == 200 and r.json()["id"] == "x-1" and len(gw.up.ran) == 1
    assert r.json()["result"]["resultType"] == "complete" and r.headers["xcp-trace-id"]
    # And one that knows only the old way.
    r = gw.go("initialize", {"protocolVersion": "2025-06-18"}, version=None).json()["result"]
    assert r["protocolVersion"] == "2025-06-18"
    assert gw.go("notifications/initialized", rid=None, version="2025-06-18").status_code == 202
    assert gw.go(version="2025-06-18").json()["result"]["content"] and len(gw.up.ran) == 2


def test_the_endpoint_is_no_way_round_anything(gw, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "security"))
    from xcpsec.argfirewall import ArgSpec, ArgumentFirewall
    for k, v in {"_SECURITY_OK": True, "_guard": object(), "_ArgFW": ArgumentFirewall,
                 "_ArgSpec": ArgSpec}.items():
        monkeypatch.setattr(gw.mod, k, v, raising=False)
    refused = lambda r: (r.status_code == 200 and r.json()["result"]["isError"]  # noqa: E731
                         and r.json()["result"]["_meta"][F.REFUSAL]["status"])
    pay = {"name": "pay", "arguments": {"cents": 61}}
    assert refused(gw.go(scopes=())) == 403                         # no mandate
    assert refused(gw.go(scopes=("mcp:tools/pay",))) == 403         # not for this tool
    r = gw.go(params=pay)
    assert refused(r) == 403 and "exceeds the limit" in r.json()["result"]["content"][0]["text"]
    assert refused(gw.go(params={"name": "wipe", "arguments": {}})) == 403
    assert refused(gw.go(params={"name": "read", "arguments": {"url": "http://169.254.169.254/"}})) == 400
    assert gw.go(origin="https://evil.example").status_code == 403
    assert gw.go(path="/mcp/other").status_code == 404
    gw.mod.registry.revoke(A)
    r = gw.go()
    assert r.status_code == 401 and r.json()["error"]["code"] == F.NOT_VERIFIED
    assert gw.go("tools/list").status_code == 401, "a killed agent opens no new session"
    assert not gw.up.ran
    assert gw.get("/mcp").status_code == 405 == gw.delete("/mcp").status_code


def test_a_retry_key_in_the_message_makes_a_retry_safe(gw):
    p = {"name": "read", "arguments": {"q": "1"}, "_meta": {F.RETRY_KEY: "k"}}
    first, second = gw.go(params=p), gw.go(params=p, rid=2)
    assert len(gw.up.ran) == 1 and second.headers["idempotent-replayed"] == "true"
    assert second.json()["id"] == 2 and first.json()["result"] == second.json()["result"]
    r = gw.go(params={**p, "arguments": {"q": "2"}}).json()["result"]
    assert r["_meta"][F.REFUSAL]["status"] == 422 and len(gw.up.ran) == 1


def test_a_model_is_shown_only_what_its_mandate_covers(gw):
    names = lambda **k: [t["name"] for t in gw.go(  # noqa: E731
        "tools/list", **k).json()["result"]["tools"]]
    assert names(scopes=("mcp:tools/read",)) == ["read"] and names(scopes=("x",)) == []


def test_several_servers_share_one_endpoint(gw, monkeypatch):
    monkeypatch.setattr(gw.mod, "UPSTREAMS", {"a": URL, "a__b": URL + "2"})
    names = [t["name"] for t in gw.go("tools/list").json()["result"]["tools"]]
    assert names == ["a__read", "a__pay", "a__b__read", "a__b__pay"]
    assert gw.mod._mcp_target("a__b__read") == ("a__b", "read")
    r = gw.go(params={"name": "a__b__read", "arguments": {}})
    assert not r.json()["result"].get("isError") and gw.up.ran
    r = gw.go(params={"name": "read", "arguments": {}}).json()["result"]
    assert r["isError"], "an unprefixed name belongs to no server"


def test_a_browser_may_be_let_in_by_name(gw, monkeypatch):
    monkeypatch.setattr(gw.mod, "MCP_ORIGINS", frozenset({"https://ok.example"}))
    assert gw.go(origin="https://ok.example").status_code == 200


def test_a_certificate_is_identity_enough(gw):
    """Where TLS ends at the gateway, a client needs no XCP-Agent-Identity."""
    from protocol.hashing import digest
    from starlette.testclient import TestClient
    der, seen = b"certificate", digest(b"certificate")

    async def tls(scope, receive, send):
        await gw.mod.app({**scope, "xcp.tls": {"der": der}}, receive, send)
    c = TestClient(tls)

    def go(fp, **extra):
        h, body = say("tools/call", {"name": "read", "arguments": {}}, **extra)
        h["XCP-Mandate"] = json.dumps(M.sign(SPONSOR, agent=fp, scope=["*"], mandate_id="m",
                                             not_after=int(time.time()) + 60))
        return c.post("/mcp", json=body, headers=h)
    assert not go(seen).json()["result"].get("isError") and len(gw.up.ran) == 1
    assert go(A).json()["result"]["isError"], "another agent's mandate"
    r = go(A, **{"xcp-agent-identity": f"7;8453;{A}"})
    assert r.status_code == 401 and len(gw.up.ran) == 1, "another agent's name"


def test_opening_sessions_by_speaking_is_metered(gw, monkeypatch):
    from trustfirewall.limits import RateLimiter
    monkeypatch.setattr(gw.mod, "_LIMITS", RateLimiter())
    codes = [gw.go("tools/list", fp="0x" + f"{i:064x}").status_code for i in range(40)]
    assert 429 in codes
    assert len(gw.mod.registry._b) < 40
    known = [gw.go("server/discover", fp="0x" + f"{0:064x}").status_code for _ in range(60)]
    assert 429 in known, "a handshake costs something too"


# ── the official SDK on both sides ──

def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def run(args, port, **env):
    clean = {k: v for k, v in os.environ.items() if not k.startswith("XCP_")}
    p = subprocess.Popen(args, cwd=ROOT, env={**clean, "PYTHONPATH": str(ROOT), **env},
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        for _ in range(200):
            with contextlib.suppress(OSError):
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            if p.poll() is not None:
                raise RuntimeError(p.stdout.read())
            time.sleep(0.05)
        yield
    finally:
        p.kill()
        p.wait()


SDK_SERVER = """
import sys, uvicorn
from mcp.server import MCPServer
s = MCPServer("real")
@s.tool()
def echo(message: str) -> str:
    return "Echo: " + message
uvicorn.run(s.streamable_http_app(), host="127.0.0.1", port=int(sys.argv[1]), log_level="error")
"""


@pytest.mark.parametrize("mode", ["2026-07-28", "legacy"])
def test_the_official_sdk_on_both_sides(mode):
    pytest.importorskip("mcp.server", reason="the official MCP SDK is not installed")
    try:
        from mcp.client import Client
        from mcp.client.streamable_http import streamable_http_client
        from mcp.server import MCPServer  # noqa: F401
        import httpx2
    except ImportError:
        pytest.skip("needs version 2 of the official MCP SDK")
    up, port = free(), free()
    head = {"XCP-Agent-Identity": f"7;8453;{A}", "XCP-Mandate": json.dumps(M.sign(
        SPONSOR, agent=A, scope=["mcp:tools/echo"], not_after=int(time.time()) + 600,
        mandate_id="m"))}

    async def go(headers):
        async with httpx2.AsyncClient(headers=headers, timeout=20) as h:
            async with Client(streamable_http_client(f"http://127.0.0.1:{port}/mcp",
                                                     http_client=h), mode=mode) as c:
                names = [t.name for t in (await c.list_tools()).tools]
                r = await c.call_tool("echo", {"message": "hi"})
                return names, r.is_error, r.content[0].text
    with run([sys.executable, "-c", SDK_SERVER, str(up)], up), \
            run(["sh", "entrypoint.sh"], port, HOST="127.0.0.1", PORT=str(port),
                XCP_UPSTREAMS=json.dumps({"s": f"http://127.0.0.1:{up}/mcp"}),
                XCP_MANDATE_SIGNERS=M_addr(SPONSOR)):
        assert asyncio.run(go(head)) == (["echo"], False, "Echo: hi")


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q", *sys.argv[1:]]))
