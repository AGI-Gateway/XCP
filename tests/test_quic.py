# ruff: noqa: F811  (fixtures come from test_fastpath)
"""
Calls over QUIC: that they are the same calls, and that nothing comes with them that TCP
would have kept out. The gateway's QUIC is quic-go; the client here is aioquic, so these
also show that two implementations understand each other.

Needs Go and aioquic. Without them everything is skipped, unless XCP_REQUIRE_QUIC is set,
as in CI.
"""
from __future__ import annotations

import asyncio
import contextlib
import gc
import json
import os
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

try:
    from aioquic.asyncio.client import connect
    from aioquic.asyncio.server import serve
    from aioquic.buffer import Buffer
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import ErrorCode, H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.h3.exceptions import InvalidConnectionStateError
    from aioquic.quic import events as Q
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    from aioquic.quic.packet import QuicPacketType, QuicProtocolVersion, pull_quic_header
    from aioquic.tls import Group
except ImportError:
    if os.getenv("XCP_REQUIRE_QUIC"):
        raise SystemExit("aioquic is not installed")
    if __name__ == "__main__":
        raise SystemExit(print("skipped: aioquic is not installed"))
    pytest.skip("aioquic is not installed", allow_module_level=True)

if __name__ == "__main__" and not shutil.which("go"):
    raise SystemExit("Go is not installed" if os.getenv("XCP_REQUIRE_QUIC") else
                     print("skipped: Go is not installed"))

from protocol.signing import who_has  # noqa: E402
from test_fastpath import (GO, HYBRID, Gateway, base_env, exe, free, group,  # noqa: E402,F401
                           gw, pki, tool)

GONE = (ConnectionError, asyncio.TimeoutError, InvalidConnectionStateError)
HOW = {"alpn_protocols": ["h3"], "is_client": True, "server_name": "localhost"}


class Agent(QuicConnectionProtocol):
    """An HTTP/3 client that can also behave badly."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.h3, self.waiting, self.got, self.ended = H3Connection(self._quic), {}, {}, None

    def quic_event_received(self, event):
        if isinstance(event, Q.ConnectionTerminated):
            self.ended = event
            for w in self.waiting.values():
                w.done() or w.set_exception(ConnectionError(event.reason_phrase))
        if isinstance(event, Q.StreamReset) and event.stream_id in self.waiting:
            w = self.waiting[event.stream_id]
            w.done() or w.set_exception(ConnectionError(f"reset {event.error_code:#x}"))
        for e in self.h3.handle_event(event):
            if isinstance(e, (HeadersReceived, DataReceived)):
                heads, body = self.got.setdefault(e.stream_id, ({}, bytearray()))
                if isinstance(e, HeadersReceived):
                    heads.update({k.decode(): v.decode() for k, v in e.headers})
                else:
                    body += e.data
                w = self.waiting.get(e.stream_id)
                if e.stream_ended and w and not w.done():
                    w.set_result((int(heads[":status"]), heads, bytes(body)))

    def ask(self, method, path, headers=(), body=b"", end=True):
        s = self._quic.get_next_available_stream_id()
        self.waiting[s] = asyncio.get_running_loop().create_future()
        self.h3.send_headers(s, [(b":method", method.encode()), (b":scheme", b"https"),
                                 (b":authority", b"localhost"), (b":path", path.encode()),
                                 *((k.lower().encode(), v.encode())
                                   for k, v in dict(headers).items())],
                             end_stream=end and not body)
        if body:
            self.h3.send_data(s, body, end_stream=end)
        self.transmit()
        return s

    async def answer(self, stream, wait=20):
        return await asyncio.wait_for(self.waiting[stream], wait)

    async def call(self, g, tool="read", args=None, who="a", **h):
        return await self.answer(self.start(g, tool, args, who, **h))

    def start(self, g, tool="read", args=None, who="a", **h):
        return self.ask("POST", "/v1/a2t/call", {**g.headers(who, **h),
                                                 "content-type": "application/json"},
                        json.dumps({"server": "s", "tool": tool, "arguments": args or {}}).encode())


def setup(pki, who="a", **more):
    c = QuicConfiguration(**{**HOW, **more})
    c.load_verify_locations(str(pki.dir / "ca.pem"))
    if who:
        c.load_cert_chain(pki.dir / f"{who}.pem", pki.dir / f"{who}.key")
    return c


@contextlib.asynccontextmanager
async def agent(g, who="a", ticket=None, **more):
    async with connect("127.0.0.1", g.quic, configuration=setup(g.pki, who, **more),
                       create_protocol=Agent, session_ticket_handler=ticket) as a:
        yield a


@pytest.fixture
def q(gw):
    def make(**env):
        port = free()
        g = gw(XCP_QUIC_PORT=str(port), **env)
        g.quic = port
        return g
    return make


async def until(true, wait=10):
    async with asyncio.timeout(wait):
        while not true():
            await asyncio.sleep(0.01)


def connections(g):
    gc.collect()                                        # clients that nobody closed
    with g.client() as c:
        return int(re.search(r"^xcp_fast_connections (\d+)", c.get("/metrics").text, re.M)[1])


def only_the_one_that_asks(g, wait=5):
    """Whether everything that was counted has been given back."""
    end = time.monotonic() + wait
    while (n := connections(g)) > 1 and time.monotonic() < end:
        time.sleep(0.05)
    print("connections", n, "after", round(time.monotonic() - end + wait, 2))
    return n == 1


# ── the same calls ─────────────────────────────────────────────────────────

def test_a_call_is_judged_the_same_whichever_way_it_comes(q, tool, pki):
    g = q()
    asks = {
        "allowed": dict(), "not granted": dict(scope="mcp:tools/pay"),
        "a stranger's signature": dict(key="0x" + "77" * 32),
        "another's name": dict(XCP_Agent_Identity=f"7;8453;{pki.fp['b']}"),
        "speaking for another": dict(XCP_Home_For=pki.fp["b"]),
        "too much": dict(tool="pay", args={"cents": 61}), "no amount": dict(tool="pay"),
        "an attack": dict(args={"q": "x; rm -rf /"}),
        "inside": dict(args={"u": "http://169.254.169.254/"})}

    async def run():
        out = {}
        async with agent(g) as a:
            for what, k in asks.items():
                s, h, b = await a.call(g, **k)
                out[what] = s, json.loads(b)
                assert what == "speaking for another" or h.get("xcp-trace-id") or s == 401
            assert a._quic.tls.alpn_negotiated == "h3"
        return out
    by_quic = asyncio.run(run())
    by_tcp = {what: g.call(**k) for what, k in asks.items()}
    assert by_quic == {what: (r.status_code, r.json()) for what, r in by_tcp.items()}
    assert [by_quic[w][0] for w in asks] == [200, 403, 403, 401, 401, 403, 403, 400, 400]
    assert len(tool.ran) == 2
    heads = [{k.lower(): v for k, v in h.items()} for h in tool.heads]
    assert heads[0]["xcp-agent-identity"] == heads[1]["xcp-agent-identity"]
    # This is how a client that began with TCP learns that it can.
    assert by_tcp["allowed"].headers["alt-svc"] == f'h3=":{g.quic}"; ma=3600'


def test_an_mcp_client_can_use_it(q, tool):
    g = q()

    async def run():
        async with agent(g) as a:
            return await a.answer(a.ask(
                "POST", "/mcp/s", {**g.headers(), "content-type": "application/json"},
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                            "params": {"name": "read", "arguments": {}}}).encode()))
    s, _, b = asyncio.run(run())
    assert s == 200 and json.loads(b)["result"]["content"][0]["text"] == "done"


def test_one_key_and_one_budget_for_both(q, tool):
    g = q()

    async def run():
        async with agent(g) as a, agent(g) as b:
            tcp = [asyncio.to_thread(g.call, args={"q": 1}, Idempotency_Key="k") for _ in range(4)]
            rs = await asyncio.gather(*(x.call(g, args={"q": 1}, Idempotency_Key="k")
                                        for x in (a, b) * 4), *tcp)
            assert len(tool.ran) == 1
            said = {r[0] if isinstance(r, tuple) else r.status_code for r in rs}
            assert said <= {200, 409} and 200 in said
            tcp = [asyncio.to_thread(g.call, "pay", {"cents": 30, "i": i}) for i in range(5)]
            rs = await asyncio.gather(*(a.call(g, "pay", {"cents": 30, "i": 9 + i})
                                        for i in range(5)), *tcp)
            return [r[0] if isinstance(r, tuple) else r.status_code for r in rs]
    assert sorted(asyncio.run(run())) == [200] * 3 + [403] * 7 and len(tool.ran) == 4


def test_a_group_can_be_called_by_quic(group, tool, pki):
    port = free()
    gs = [group("g0", XCP_QUIC_PORT=str(port)), group("g1"), group("g2")]
    gs[0].quic = port

    async def run():
        for who in "abc":                               # not all of them can be at home here
            async with agent(gs[0], who) as a:
                assert (await a.call(gs[0], who=who))[0] == 200
    asyncio.run(run())
    assert len(tool.ran) == 3


# ── who may connect ────────────────────────────────────────────────────────

@pytest.mark.parametrize("who", [None, "stranger"])
def test_without_a_known_certificate_nothing_is_answered(q, tool, who):
    """Over TCP a stranger may ask /health. Here there is nothing for one."""
    g = q()

    async def run():
        with pytest.raises(GONE):
            async with agent(g, who) as a:
                await a.answer(a.ask("GET", "/health"), 5)
    asyncio.run(run())
    assert only_the_one_that_asks(g) and not tool.ran


def test_what_is_not_for_agents_is_not_there(q):
    g = q()

    async def run():
        async with agent(g) as a:
            for m, p in (("POST", "/admin/revoke"), ("GET", "/admin/journal/checkpoint"),
                         ("GET", "/metrics"), ("GET", "/v1/home"), ("POST", "/v1/home/revoke"),
                         ("GET", "/health")):
                assert (await a.answer(a.ask(m, p, {"authorization": "Bearer t"})))[0] == 404, p
            assert (await a.answer(a.ask("POST", "/v1/session/open", {}, json.dumps(
                {"footprint": g.pki.fp["a"], "tier": "A1xH1"}).encode())))[0] == 200
    asyncio.run(run())


def test_a_revoked_agent_is_stopped_on_the_connection_it_has(q, tool):
    g = q()

    async def run():
        async with agent(g) as a:
            assert (await a.call(g))[0] == 200
            await asyncio.to_thread(lambda: g.client().post(
                "/admin/revoke", headers={"authorization": "Bearer t"},
                json={"footprint": g.pki.fp["a"]}))
            assert (await a.call(g))[0] == 401
    asyncio.run(run())
    assert len(tool.ran) == 1


# ── what is sent before the handshake is over ──────────────────────────────

def kinds(datagram):
    """The types of the packets in a datagram, up to the first with a short header."""
    b, out = Buffer(data=datagram), []
    while not b.eof() and datagram[b.tell()] & 0x80:
        start = b.tell()
        h = pull_quic_header(b)
        out.append(h.packet_type)
        b.seek(start + h.packet_length)
    return out


def test_no_ticket_so_no_early_data(q):
    g, tickets = q(), []

    async def run():
        async with agent(g, ticket=tickets.append) as a:
            assert (await a.call(g))[0] == 200
            await asyncio.sleep(0.3)
    asyncio.run(run())
    assert not tickets, "a ticket is what early data and resumption are made with"


async def a_ticket_from_elsewhere(pki):
    """What a server that allows early data gives its clients."""
    kept, got = {}, []
    c = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
    c.load_cert_chain(pki.dir / "g0.pem", pki.dir / "g0.key")
    s = await serve("127.0.0.1", 0, configuration=c, session_ticket_fetcher=kept.get,
                    session_ticket_handler=lambda t: kept.__setitem__(t.ticket, t))
    port = s._transport.get_extra_info("sockname")[1]
    async with connect("127.0.0.1", port, configuration=setup(pki),
                       session_ticket_handler=got.append) as a:
        await a.ping()
        await until(lambda: got)
    s.close()
    return got[0]


def test_early_data_is_not_a_call(q, tool):
    """A client may send a call before the handshake is over, if it has a ticket. Were that
    accepted, whoever recorded the packets could have the call made again."""
    g = q()

    async def run():
        t = await a_ticket_from_elsewhere(g.pki)
        async with connect("127.0.0.1", g.quic, configuration=setup(g.pki, session_ticket=t),
                           create_protocol=Agent, wait_connected=False) as a:
            sent, send, hold = [], a._transport.sendto, True

            def only_the_start(d, *x):
                """Everything but what finishes the handshake, as if it had been recorded."""
                k = kinds(d)
                sent.extend(k)
                if not hold or k and QuicPacketType.HANDSHAKE not in k:
                    send(d, *x)
            a._transport.sendto = only_the_start
            s = a.start(g)
            await until(lambda: QuicPacketType.HANDSHAKE in sent)
            assert QuicPacketType.ZERO_RTT in sent, "no early data was sent"
            await asyncio.sleep(0.5)
            assert not tool.ran, "a call was made for someone who had shown nothing"
            hold = False
            assert (await a.answer(s))[0] == 200        # asked again, now that it may be
            assert not a._quic.tls.early_data_accepted and not a._quic.tls.session_resumed
    asyncio.run(run())
    assert len(tool.ran) == 1


def test_nothing_is_remembered_about_an_address_that_has_not_answered(q):
    """Anyone can put anyone's address on a packet. The answer to a first one is a question
    that is smaller than it, and costs the gateway nothing to have asked."""
    g = q(XCP_MAX_CONNECTIONS_PER_ADDRESS="8")
    for i in range(60):
        c = QuicConnection(configuration=setup(g.pki))
        c.connect(("127.0.0.1", g.quic), now=time.time())
        sent = [d for d, _ in c.datagrams_to_send(now=time.time())]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(3)
            for d in sent:
                s.sendto(d, ("127.0.0.1", g.quic))
            back = s.recv(4096)
        assert kinds(back) == [QuicPacketType.RETRY]
        assert len(back) < sum(map(len, sent)) / 3
    assert only_the_one_that_asks(g)

    async def run():                                    # and there is still room
        async with agent(g) as a:
            assert (await a.call(g))[0] == 200
    asyncio.run(run())


# ── limits ─────────────────────────────────────────────────────────────────

def test_a_call_counts_as_a_connection(q, tool):
    """A hundred calls fit in one QUIC connection. The limits must not become a hundred
    times looser with it, and everything taken has to be given back."""
    g = q(XCP_MAX_CONNECTIONS_PER_ADDRESS="5", XCP_RATE_LIMIT="0", XCP_LOOP_LIMIT="0")
    gc.collect()
    tool.mode = "wait"

    async def run():
        async with agent(g) as a:
            first = [a.start(g, args={"i": i}) for i in range(4)]
            await until(lambda: len(tool.ran) == 4)
            s, h, b = await a.call(g, args={"i": 9})
            assert s == 503 and h["retry-after"] == "1" and b"not made" in b
            with pytest.raises(GONE):
                async with asyncio.timeout(3):
                    async with agent(g, "b"):
                        pass
            tool.gate.set()
            assert {(await a.answer(s))[0] for s in first} == {200}
    asyncio.run(run())
    assert len(tool.ran) == 4
    assert only_the_one_that_asks(g)


def test_calls_begun_and_dropped_run_out(q, tool):
    """The rapid reset of HTTP/2 (CVE-2023-44487): begin, cancel, begin."""
    g = q()

    async def run():
        async with agent(g) as a, agent(g, "b") as b:
            head = g.headers()

            async def drop(n):
                for s in [a.ask("POST", "/v1/a2t/call", head, b"{", end=False) for _ in range(n)]:
                    a._quic.reset_stream(s, 0x10C)
                a.transmit()
                await asyncio.sleep(0.05)
            for _ in range(4):                          # an agent that changes its mind
                await drop(20)
            assert (await a.call(g))[0] == 200
            with contextlib.suppress(Exception):
                for _ in range(40):
                    await drop(20)
            await until(lambda: a.ended)
            assert a.ended.error_code == ErrorCode.H3_EXCESSIVE_LOAD
            assert (await b.call(g, who="b"))[0] == 200
    asyncio.run(run())
    assert len(tool.ran) == 2
    assert only_the_one_that_asks(g)


def test_packets_that_make_no_sense_are_survived(q, tool):
    """Noise, and real first packets that were damaged, cut short or run together."""
    g = q()
    seed = random.randrange(1 << 30)
    r = random.Random(seed)
    print("seed", seed)
    c = QuicConnection(configuration=setup(g.pki))
    c.connect(("127.0.0.1", g.quic), now=time.time())
    real = [d for d, _ in c.datagrams_to_send(now=time.time())]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _ in range(8000):
            d = bytearray(r.choice(real))
            for _ in range(r.randrange(4)):
                d[r.randrange(len(d)) if r.random() < .5 else r.randrange(60)] = r.randrange(256)
            s.sendto(r.choice([d, d[:r.randrange(1, 1200)], r.randbytes(r.randrange(1, 1400)),
                               (d + r.choice(real))[:1400]]), ("127.0.0.1", g.quic))
    assert only_the_one_that_asks(g, 15)

    async def run():
        async with agent(g) as a:
            assert (await a.call(g))[0] == 200
    asyncio.run(run())
    assert len(tool.ran) == 1


def test_a_body_that_does_not_arrive_is_not_waited_for(q, tool):
    g = q(XCP_BODY_TIMEOUT="1")

    async def run():
        async with agent(g) as a:
            t = time.monotonic()
            s = a.ask("POST", "/v1/a2t/call", g.headers(), b'{"server"', end=False)
            try:
                assert (await a.answer(s, 6))[0] == 408
            except ConnectionError:
                pass
            assert time.monotonic() - t < 4
            assert (await a.call(g))[0] == 200
    asyncio.run(run())
    assert len(tool.ran) == 1


def test_headers_and_bodies_have_the_same_limits(q, tool):
    g = q()

    async def run():
        async with agent(g) as a:
            with contextlib.suppress(ConnectionError):
                assert (await a.answer(a.ask("POST", "/v1/a2t/call", {
                    **g.headers(), **{f"x-{i}": "y" * 7000 for i in range(10)}},
                    b"{}")))[0] in (431, 413)
        async with agent(g) as a:
            big = {"q": "z" * (17 << 20)}
            assert (await a.call(g, args=big))[0] == 413 == g.call(args=big).status_code
    asyncio.run(run())
    assert not tool.ran


# ── what QUIC can do and TCP cannot ────────────────────────────────────────

def test_a_call_survives_a_change_of_network(q, tool):
    """The agent moves to another address in the middle of a call. The certificate is who
    it is, so nothing has to be shown again, and its budget and retry keys are the same."""
    g = q()

    async def run():
        async with agent(g) as a:
            assert (await a.call(g, "pay", {"cents": 60}, Idempotency_Key="p"))[0] == 200
            tool.mode = "wait"
            s = a.start(g, args={"q": 1})
            await until(lambda: len(tool.ran) == 2)
            old = a._transport
            new, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                lambda: Moved(a), local_addr=("0.0.0.0", 0))
            assert new.get_extra_info("sockname") != old.get_extra_info("sockname")
            a._transport = new
            old.close()                                 # the old network is gone
            a.change_connection_id()                    # as a client that moves should
            await a.ping()
            tool.gate.set()
            assert (await a.answer(s))[0] == 200
            assert (await a.call(g, "pay", {"cents": 41}))[0] == 403
            again = await a.call(g, "pay", {"cents": 60}, Idempotency_Key="p")
            assert again[0] == 200 and again[1]["idempotent-replayed"] == "true"
    asyncio.run(run())
    assert len(tool.ran) == 2


class Moved(asyncio.DatagramProtocol):
    def __init__(self, a):
        self.a = a

    def datagram_received(self, data, addr):
        self.a.datagram_received(data, addr)


def test_version_two_of_quic(q):
    g = q()

    async def run(v):
        async with agent(g, supported_versions=[v], original_version=v) as a:
            assert (await a.call(g))[0] == 200 and a._quic._version == v
    asyncio.run(run(QuicProtocolVersion.VERSION_1))
    asyncio.run(run(QuicProtocolVersion.VERSION_2))


# ── stopping ───────────────────────────────────────────────────────────────

def test_a_call_in_progress_is_answered_before_it_stops(q, tool):
    g = q()

    async def run():
        async with agent(g) as a:
            tool.mode = "wait"
            s = a.start(g)
            await until(lambda: tool.ran)
            g.p.send_signal(signal.SIGTERM)
            await asyncio.sleep(0.6)
            tool.gate.set()
            assert (await a.answer(s))[0] == 200
    t = time.monotonic()
    asyncio.run(run())
    g.p.wait(10)
    assert time.monotonic() - t < 10, "it waited for a client that had nothing more to ask"
    last = [p.read_text().splitlines()[-1] for p in Path(g.env["XCP_JOURNAL"]).glob("*.jsonl")]
    assert all(json.loads(x)["kind"] == "stopped" for x in last)


# ── configuration ──────────────────────────────────────────────────────────

def test_post_quantum_or_nothing(q, tool):
    """The key agreement QUIC used is the one that was required."""
    g = q(XCP_PQ="require", XCP_MANDATE_SIGNERS=who_has(HYBRID))

    async def run():
        async with agent(g) as a:
            if Group.X25519MLKEM768 not in a._quic.tls._supported_groups:
                pytest.skip("this cryptography has no ML-KEM")
            assert (await a.call(g, key=HYBRID))[0] == 200
        old = Agent.connect

        def curves_only(self, addr, transmit=True):
            first = self._quic._initialize

            def init(*x, **k):
                first(*x, **k)
                self._quic.tls._supported_groups = [Group.X25519, Group.SECP256R1]
            self._quic._initialize = init
            old(self, addr, transmit)
        Agent.connect = curves_only
        try:
            with pytest.raises(GONE):
                async with asyncio.timeout(5):
                    async with agent(g) as a:
                        await a.call(g, key=HYBRID)
        finally:
            Agent.connect = old
    asyncio.run(run())
    assert len(tool.ran) == 1


def test_unset_there_is_no_quic(gw, tool):
    g = gw()
    assert "alt-svc" not in g.call().headers
    with open(f"/proc/{g.p.pid}/net/udp") as f:
        mine = {os.readlink(p).split("[")[-1][:-1] for p in Path(f"/proc/{g.p.pid}/fd").iterdir()
                if "socket" in os.readlink(p)}
        assert not [x for x in f.read().splitlines()[1:] if x.split()[9] in mine]


@pytest.mark.parametrize("port", ["0", "70000", "x"])
def test_a_port_that_is_not_one(pki, tmp_path, port):
    from core.fastpath import launch as L
    with pytest.raises(L.CannotStart, match="XCP_QUIC_PORT"):
        L.configuration(base_env(pki, tmp_path, XCP_QUIC_PORT=port))


def test_a_port_that_is_taken_stops_the_start(gw):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        with pytest.raises(RuntimeError, match="QUIC"):
            gw(XCP_QUIC_PORT=str(s.getsockname()[1]))


def test_the_python_gateway_refuses_what_it_cannot_do():
    p = subprocess.run([sys.executable, "-c", "import core.gateway.xcp_gateway"], cwd=ROOT,
                       env={**os.environ, "XCP_QUIC_PORT": "8443"}, capture_output=True, text=True)
    assert p.returncode and "ROLE=fast" in p.stderr


def test_what_go_has_to_show():
    """quic_test.go: a call longer than the idle limit, a client that tries early data, and
    the channel value of the Internet-Draft as Go and Python compute it."""
    subprocess.run(["go", "test", *(["-race"] if os.getenv("XCP_FAST_RACE") else []), "-count=1",
                    "-run", "QUIC", "."], cwd=GO, check=True,
                   env={**os.environ, "XCP_PYTHON": sys.executable})


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q", "-x"]))
