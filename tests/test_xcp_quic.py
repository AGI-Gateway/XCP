"""
The QUIC binding of the Internet-Draft (rfc/xcp_quic.py): what it lets an XCP connection
do, and what it must not let anyone do.

Needs aioquic. Without it everything is skipped, unless XCP_REQUIRE_QUIC is set, as in CI.
"""
from __future__ import annotations

import asyncio
import contextlib
import datetime
import os
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "rfc")]

try:
    import aioquic  # noqa: F401
except ImportError:
    if os.getenv("XCP_REQUIRE_QUIC"):
        raise SystemExit("aioquic is not installed")
    if __name__ == "__main__":
        raise SystemExit(print("skipped: aioquic is not installed"))
    pytest.skip("aioquic is not installed", allow_module_level=True)

import xcp_quic as X  # noqa: E402
import xcp_segment as S  # noqa: E402
from aioquic.asyncio.server import serve  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

AGENT, GATEWAY, OTHER = (Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32) for n in (1, 2, 3))


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    """An accepter's certificate, its key, and the authority that issued it."""
    d = tmp_path_factory.mktemp("tls")
    now, ca = datetime.datetime.now(datetime.timezone.utc), None
    for name in ("ca", "localhost"):
        k = ec.generate_private_key(ec.SECP256R1())
        n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        by, issuer, top = *(ca or (k, n)), ca is None
        c = (x509.CertificateBuilder().subject_name(n).issuer_name(issuer)
             .public_key(k.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(now - datetime.timedelta(days=1))
             .not_valid_after(now + datetime.timedelta(days=1))
             .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
             .add_extension(x509.BasicConstraints(top, None), True)
             .add_extension(x509.KeyUsage(not top, False, False, False, False, top, top,
                                          False, False), True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                 by.public_key()), False)
             .sign(by, hashes.SHA256()))
        ca = ca or (k, n)
        (d / f"{name}.pem").write_bytes(c.public_bytes(serialization.Encoding.PEM))
    (d / "localhost.key").write_bytes(k.private_bytes(serialization.Encoding.PEM,
                                                      serialization.PrivateFormat.PKCS8,
                                                      serialization.NoEncryption()))
    return str(d / "localhost.pem"), str(d / "localhost.key"), str(d / "ca.pem")


class World:
    """An accepter, what it did, and ways to reach it."""

    def __init__(self, cert):
        self.cert, self.ca, self.did = cert[:2], cert[2], []
        self.host = X.Host(GATEWAY, [S.spki(AGENT)], self.perform)
        self.links = []

    def perform(self, s):
        self.did.append(s.payload)
        return b"did " + s.payload

    async def __aenter__(self):
        w = self

        class Seen(X.Link):
            host = w.host

            def __init__(self, *a, **k):
                super().__init__(*a, **k)
                w.links.append(self)
        self.link = Seen
        self.server = await X.listen(self.host, *self.cert, link=Seen)
        self.port = self.server._transport.get_extra_info("sockname")[1]
        return self

    async def __aexit__(self, *_):
        self.server.close()

    def dial(self, **k):
        return X.dial("127.0.0.1", self.port, self.ca, **k)


def scene(f):
    """Run an async test with an accepter of its own, for at most 30 seconds."""
    def test(cert):
        async def run():
            async with asyncio.timeout(30), World(cert) as w:
                await f(w)
        asyncio.run(run())
    test.__name__, test.__doc__ = f.__name__, f.__doc__
    return test


def caller(key=AGENT):
    return X.Caller(key, S.spki(GATEWAY))


async def refused(quic, data, code=X.BAD_SEGMENT, stream=None):
    """That a stream which carries this is ended with `code`, and nothing is said."""
    n = quic.stream() if stream is None else stream
    quic.put(n, data)
    with pytest.raises(ConnectionError, match=rf"\({code}\)"):
        await quic.get(n)


# ── what it is for ─────────────────────────────────────────────────────────

@scene
async def test_many_connections_share_one_handshake(w):
    async with w.dial() as q:
        cs = [await caller().open(q) for _ in range(20)]
        got = await asyncio.gather(*(c.act(b"%d" % i) for i, c in enumerate(cs)))
        assert got == [(S.PERFORMED, b"did %d" % i) for i in range(20)]
        assert len({c.at[1] for c in cs}) == 20 and len(w.links) == 1
        cs[0].update([(S.PURPOSE, b"p")])
        assert await cs[0].act(b"after") == (S.PERFORMED, b"did after")
        for c in cs:
            await c.close()
        assert not w.host.held


@scene
async def test_a_stream_that_is_held_up_holds_up_only_itself(w):
    """Half of a large segment has arrived on one stream. The others go on."""
    async with w.dial() as q:
        slow, quick = await caller().open(q), await caller().open(q)
        n = slow.action(b"x" * 300_000)
        d = slow.kept[n]
        q.put(slow.at[1], d[:150_000])
        assert await quick.act(b"now") == (S.PERFORMED, b"did now")
        assert w.did == [b"now"]
        q.put(slow.at[1], d[150_000:])
        assert (await slow.outcome(n))[0] == S.PERFORMED


@scene
async def test_moving_to_another_network_changes_nothing(w):
    async with w.dial() as q:
        c = await caller().open(q)
        await c.act(b"1")
        value, old = X.channel(q._quic), q._transport

        class Moved(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                q.datagram_received(data, addr)
        q._transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            Moved, local_addr=("0.0.0.0", 0))
        old.close()
        q.change_connection_id()
        assert await c.act(b"2") == (S.PERFORMED, b"did 2")
        assert X.channel(q._quic) == value == w.links[0].channel and len(w.links) == 1


@scene
async def test_after_a_loss_it_goes_on_and_nothing_is_done_twice(w):
    """The answer to an action is lost with the QUIC connection that it was on."""
    async with w.dial() as q:
        c = await caller().open(q)
        await c.act(b"first")
        w.links[0].transmit = lambda: None              # nothing comes back any more
        n = c.action(b"pay")
        c.send(n)
        while len(w.did) < 2:
            await asyncio.sleep(0.01)
        async with w.dial() as again:
            assert X.channel(again._quic) != X.channel(q._quic)
            await c.attach(again)
            assert await c.outcome(n) == (S.PERFORMED, b"did pay")
            assert await c.act(b"next") == (S.PERFORMED, b"did next")
    assert w.did == [b"first", b"pay", b"next"]


@scene
async def test_an_outcome_is_the_same_octets_every_time(w):
    async with w.dial() as q:
        c = await caller().open(q)
        n = c.action(b"pay")
        c.send(n)
        c.send(n)
        assert await q.get(c.at[1]) == await q.get(c.at[1]) and w.did == [b"pay"]


@pytest.mark.parametrize("how", ["reset", "fin"])
def test_a_stream_that_ends_says_nothing_about_the_connection(cert, how):
    """QUIC's own signals are not sealed by the agent, so they do not end what it opened."""
    async def run():
        async with asyncio.timeout(30), World(cert) as w, w.dial() as q:
            c = await caller().open(q)
            n = c.action(b"pay")
            c.send(n)
            if how == "reset":
                await asyncio.sleep(0.1)
                q._quic.reset_stream(c.at[1], X.NO_ERROR)
            else:
                q._quic.send_stream_data(c.at[1], b"", end_stream=True)
            q.transmit()
            await asyncio.sleep(0.1)
            assert w.host.held[c.cid].at is None
            await c.attach(q)                           # another stream of the same connection
            assert (await c.outcome(n), w.did) == ((S.PERFORMED, b"did pay"), [b"pay"])
    asyncio.run(run())


@scene
async def test_an_attached_connection_leaves_where_it_was(w):
    async with w.dial() as q, w.dial() as p:
        c = await caller().open(q)
        old = c.at[1]
        await c.attach(p)
        with pytest.raises(ConnectionError, match=rf"\({X.MOVED}\)"):
            await q.get(old)
        assert await c.act(b"here") == (S.PERFORMED, b"did here")


# ── what it must not let anyone do ─────────────────────────────────────────

@scene
async def test_segments_cannot_be_relayed_from_one_connection_to_another(w):
    """Someone in the middle has a certificate that the agent accepts, and passes on what the
    agent sends. The value in the segment is that of the agent's connection to them."""
    async with w.dial() as theirs, w.dial() as ours:
        o = caller().hello(theirs)
        await refused(ours, o)
        c = await caller().open(theirs)
        a = S.Segment(S.ATTACH, c.cid, c.id, c.to, options=[
            (S.CHANNEL, X.channel(theirs._quic))]).seal(AGENT, c.context).encode()
        await refused(ours, a)
        await c.act(b"still there")
    assert w.did == [b"still there"]


@scene
async def test_the_answer_is_checked_as_the_question_was(w):
    """An ACCEPT that was sealed for another transport connection."""
    async with w.dial() as q:
        was = w.host.open

        def elsewhere(s, data, at):
            at[0].channel = bytes(32)
            return was(s, data, at)
        w.host.open = elsewhere
        with pytest.raises(S.Refused, match="not an answer"):
            await caller().open(q)


@scene
async def test_whoever_keeps_getting_it_wrong_is_cut_off(w):
    async with w.dial() as q:
        for _ in range(X.PATIENCE):
            await refused(q, b"\0" * 200)
        q.put(q.stream(), b"\0" * 200)
        await asyncio.wait_for(q.wait_closed(), 5)
        assert q.ended.error_code == X.BAD_SEGMENT


@scene
async def test_an_accepter_that_stops_sends_its_peers_elsewhere(w):
    """Another instance, that shares what this one knows about its connections."""
    other = await X.listen(w.host, *w.cert)
    port = other._transport.get_extra_info("sockname")[1]
    async with w.dial() as q, X.dial("127.0.0.1", port, w.ca) as p:
        c = await caller().open(q)
        await c.act(b"1")
        w.links[0].stop()
        with pytest.raises(ConnectionError, match=rf"\({X.STOPPING}\)"):
            await q.get(c.at[1])
        await c.attach(p)
        assert await c.act(b"2") == (S.PERFORMED, b"did 2")
    other.close()


@scene
async def test_an_agent_that_was_revoked_meanwhile_does_not_come_back(w):
    async with w.dial() as q:
        c = await caller().open(q)
        await c.act(b"1")
        w.host.peers.clear()
        with pytest.raises(ConnectionError, match=rf"\({X.BAD_SEGMENT}\)"):
            await c.attach(q)
        assert w.did == [b"1"]


@scene
async def test_nobody_else_can_take_a_connection_over(w):
    async with w.dial() as q:
        c = await caller().open(q)
        w.host.peers[S.endpoint_id(S.spki(OTHER))] = S.spki(OTHER)      # one who is let in
        it = await caller(OTHER).open(q)
        mk = lambda key, source, cid=c.cid, context=c.context: S.Segment(  # noqa: E731
            S.ATTACH, cid, source, c.to, options=[(S.CHANNEL, X.channel(q._quic))]).seal(
                key, context).encode()
        for bad in (mk(OTHER, c.id), mk(OTHER, it.id), mk(OTHER, it.id, context=it.context),
                    mk(AGENT, c.id, cid=b"?" * 16), mk(AGENT, c.id, context=it.context)):
            await refused(q, bad)
        assert await c.act(b"mine") == (S.PERFORMED, b"did mine")


@scene
async def test_nothing_after_close(w):
    async with w.dial() as q:
        d = await caller().open(q)
        one, two = d.action(b"one"), d.seq + 1
        d.seq += 1
        last = S.Segment(S.CLOSE, d.cid, d.id, d.to, seq=two).seal(AGENT, d.context).encode()
        q.put(d.at[1], d.kept[one] + last + d.kept[d.action(b"after")])
        assert await d.outcome(one) == (S.PERFORMED, b"did one")
        assert S.decode(await q.get(d.at[1]))[0].type == S.CLOSE
        with pytest.raises(ConnectionError):
            await q.get(d.at[1])
        assert w.did == [b"one"] and d.cid not in w.host.held


@scene
async def test_an_opening_that_was_recorded_leads_to_nothing(w):
    async with w.dial() as q:
        o = caller().hello(q)
        n = q.stream()
        q.put(n, o)
        assert S.decode(await q.get(n))[0].type == S.ACCEPT
        await refused(q, o)                             # the same again, on the same connection
        await refused(q, S.Segment(S.ACTION, S.decode(o)[0].connection, S.decode(o)[0].source,
                                   S.decode(o)[0].destination, seq=1, payload=b"pay").seal(
                                       OTHER, S.ZERO).encode(), stream=n)
    assert not w.did


@scene
async def test_everything_wrong_is_refused_alike(w):
    """One code for all of it, so that nobody can feel their way to a segment that passes."""
    async with w.dial() as q:
        c = await caller().open(q)
        good = caller()
        o = S.decode(good.hello(q))[0]
        mk = lambda key=AGENT, **k: S.Segment(**{**o.__dict__, "signature": b"", **k}).seal(  # noqa: E731
            key, S.ZERO).encode()
        no_channel = [x for x in o.options if x[0] != S.CHANNEL]
        for bad in (b"\0" * 200, mk(type=S.QUERY), mk(type=S.ACTION, seq=1), mk(key=OTHER),
                    mk(destination=b"z" * 32), mk(options=no_channel), mk(connection=c.cid),
                    mk(options=[*no_channel, (S.CHANNEL, bytes(32))]),
                    mk()[:-1] + bytes([mk()[-1] ^ 1]), mk(payload=b"x" * 70_000),
                    b"\x11\0\xff\xff\xff\xff\xff\xff" + b"\0" * 100):
            await refused(q, bad)
        # and the connections beside it have not noticed
        assert await c.act(b"fine") == (S.PERFORMED, b"did fine")


@scene
async def test_a_stream_belongs_to_one_connection(w):
    """A segment of one XCP connection, on the stream of another."""
    async with w.dial() as q:
        a, b = await caller().open(q), await caller().open(q)
        n = a.action(b"pay")
        await refused(q, a.kept[n], stream=b.at[1])
        await refused(q, caller().hello(q), stream=a.at[1])
    assert not w.did


@scene
async def test_streams_opened_and_dropped_run_out(w):
    """The rapid reset of HTTP/2: never many at once, so only a limit over time stops it."""
    async with w.dial() as q:
        await caller().open(q)
        t = time.monotonic()
        while q.ended is None and time.monotonic() - t < 15:
            for _ in range(20):
                with contextlib.suppress(Exception):
                    n = q.stream()
                    q._quic.send_stream_data(n, b"x")
                    q._quic.reset_stream(n, 0)
            q.transmit()
            await asyncio.sleep(0.01)
        assert q.ended and q.ended.error_code == X.LIMIT
    async with w.dial() as q:
        assert await (await caller().open(q)).act(b"others") == (S.PERFORMED, b"did others")


@scene
async def test_nothing_but_streams_for_segments(w):
    """No unidirectional streams and no datagrams: neither keeps a connection's order."""
    async with w.dial() as q:
        assert q._quic._remote_max_streams_uni == 0
        assert not q._quic._remote_max_datagram_frame_size


# ── early data ─────────────────────────────────────────────────────────────

@scene
async def test_no_tickets_and_no_resuming(w):
    got = []
    async with X.connect("127.0.0.1", w.port, configuration=w_conf(w), create_protocol=X.Dial,
                         session_ticket_handler=got.append) as q:
        await (await caller().open(q)).act(b"1")
        await asyncio.sleep(0.2)
    assert not got
    with pytest.raises(ValueError, match="early data"):
        async with w.dial(session_ticket=object()):
            pass


def w_conf(w, **k):
    c = X.configuration(True, server_name="localhost", **k)
    c.load_verify_locations(w.ca)
    return c


@scene
async def test_early_data_is_refused_even_by_a_server_that_was_set_up_to_take_it(w):
    """The mistake this has to survive: a QUIC library with 0-RTT switched on. A segment that
    arrives before the handshake is over may be a recording."""
    kept, got = {}, []
    c = X.configuration(False)
    c.load_cert_chain(*w.cert)
    s = await serve("127.0.0.1", 0, configuration=c, create_protocol=w.link,
                    session_ticket_fetcher=kept.get,
                    session_ticket_handler=lambda t: kept.__setitem__(t.ticket, t))
    port = s._transport.get_extra_info("sockname")[1]
    async with X.connect("127.0.0.1", port, configuration=w_conf(w), create_protocol=X.Dial,
                         session_ticket_handler=got.append) as q:
        first = await caller().open(q)
        await first.act(b"1")
        while not got:
            await asyncio.sleep(0.01)
    async with X.connect("127.0.0.1", port, configuration=w_conf(w, session_ticket=got[0]),
                         create_protocol=X.Dial, wait_connected=False) as q:
        # The exporter does not exist yet, so an honest OPEN cannot even be made. Anything
        # else that is sent now must not be looked at.
        with pytest.raises(S.Refused, match="handshake"):
            caller().hello(q)
        n = q.stream()
        q.put(n, b"early")
        with pytest.raises(ConnectionError):
            await q.get(n)
        assert w.links[-1]._quic.tls.early_data_accepted, "this server was meant to take it"
        assert w.links[-1].streams == {}, "it was read"
    s.close()


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q", "-x"]))
