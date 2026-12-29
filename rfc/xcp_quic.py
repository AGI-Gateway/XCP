"""
Reference binding of draft-agigateway-agentproto-xcp-00 to QUIC (Section 9.2).

It shows that the binding can be implemented as written, and is what the tests attack. It
uses aioquic, reads a TLS secret that aioquic does not hand out, keeps everything in memory
and judges a peer only by a list of keys. Keep it away from production traffic.

    python3 rfc/xcp_quic.py channel HOST PORT CA ALPN      print the channel value
"""
from __future__ import annotations

import asyncio
import contextlib
import os
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from aioquic import tls  # noqa: E402
from aioquic.asyncio.client import connect  # noqa: E402
from aioquic.asyncio.protocol import QuicConnectionProtocol  # noqa: E402
from aioquic.asyncio.server import serve  # noqa: E402
from aioquic.quic import events as Q  # noqa: E402
from aioquic.quic.configuration import QuicConfiguration  # noqa: E402
from aioquic.quic.packet import QuicProtocolVersion  # noqa: E402

from xcp_segment import (  # noqa: E402
    ACCEPT, ACTION, ATTACH, CHANNEL, CLOSE, ENDPOINT, FIXED, MAX_HEADER, MAX_PAYLOAD, NONCE,
    OPEN, OUTCOME, OUTCOME_OF, RESET, SEAL, ZERO, Receiver, Refused, Segment, advance,
    credential, decode, endpoint_id, h, joint_context, spki, verify)

ALPN = "xcp-00"
# What a stream or a connection is ended with. There is one code for everything that is wrong
# with a segment: its sender is not known, and is not told which check it failed.
NO_ERROR, BAD_SEGMENT, LIMIT, MOVED, STOPPING = range(5)

FIRST_MOST = 65535                                # octets before a stream has an XCP connection
OPENS, OPENS_AGAIN = 100, 2.0                     # streams at once and at first, then per second
PATIENCE = 20                                     # streams that go wrong before all of them end


# ── the channel value ──────────────────────────────────────────────────────

_derive = tls.KeySchedule.derive_secret


def _and_keep_the_exporter(self, label):
    # Derived from the same secret and transcript as the application keys (RFC 9846, 7.1).
    if label in (b"c ap traffic", b"s ap traffic"):
        self.exporter = _derive(self, b"exp master")
    return _derive(self, label)


tls.KeySchedule.derive_secret = _and_keep_the_exporter


def channel(connection) -> bytes:
    """The tls-exporter value (RFC 9266) of a QUIC connection whose handshake is finished."""
    if not connection._handshake_complete:
        raise Refused("the handshake is not finished")
    ks = connection.tls.key_schedule
    label = lambda secret, name, value, n: tls.hkdf_expand_label(  # noqa: E731
        algorithm=ks.algorithm, secret=secret, label=name, hash_value=value, length=n)
    one = label(ks.exporter, b"EXPORTER-Channel-Binding", ks.hash_empty_value,
                ks.algorithm.digest_size)
    return label(one, b"exporter", ks.hash_empty_value, 32)


def configuration(client: bool, **more) -> QuicConfiguration:
    return QuicConfiguration(is_client=client, alpn_protocols=[ALPN], max_datagram_frame_size=None,
                             supported_versions=[QuicProtocolVersion.VERSION_1,
                                                 QuicProtocolVersion.VERSION_2], **more)


def whole(buffer: bytearray, most: int) -> bytes | None:
    """A segment from the front of a stream, or None if it has not all arrived."""
    if len(buffer) < FIXED.size:
        return None
    header, payload = struct.unpack_from("!HI", buffer, 2)
    end = header + payload
    if header < FIXED.size or payload > MAX_PAYLOAD or end > most:
        raise Refused("length")
    if len(buffer) < end + SEAL.size:
        return None
    end += SEAL.size + SEAL.unpack_from(buffer, end)[1]
    if end > most + SEAL.size + 4096:
        raise Refused("length")
    if len(buffer) < end:
        return None
    out = bytes(buffer[:end])
    del buffer[:end]
    return out


# ── the accepter ───────────────────────────────────────────────────────────

class Held:
    """One XCP connection. It outlives the stream, and the QUIC connection, that it is on."""

    def __init__(self, receiver, context, at):
        self.receiver, self.context, self.at = receiver, context, at
        self.seq, self.answers = 0, {}                  # action number → its number, its octets

    def acknowledged(self, upto):
        """The peer has recorded these outcomes, so what is kept for them can go."""
        old = [n for n, (seq, _) in self.answers.items() if seq <= upto]
        for n in old:
            del self.answers[n]
        self.receiver.forget(max(old, default=0))


class Host:
    """An accepter, whichever QUIC connection its peers come by."""

    def __init__(self, key, peers, perform):
        self.key, self.spki, self.id = key, spki(key), endpoint_id(spki(key))
        self.peers = {endpoint_id(p): p for p in peers}  # in place of Section 7, step 5
        self.perform, self.held = perform, {}

    def first(self, data: bytes, at) -> Held:
        """What a new stream begins with: OPEN, or ATTACH."""
        s, _ = decode(data)
        if s.type not in (OPEN, ATTACH) or s.destination != self.id:
            raise Refused("a stream begins with OPEN or ATTACH, for this endpoint")
        if s.option(CHANNEL) != at[0].channel:
            raise Refused("this was sealed for another transport connection")
        return self.open(s, data, at) if s.type == OPEN else self.attach(s, at)

    def open(self, s, data, at) -> Held:
        peer = self.peers.get(s.source)
        if peer is None or s.option(ENDPOINT) != credential(1, peer) or len(
                s.option(NONCE) or b"") < 16 or s.connection in self.held:
            raise Refused("open")
        verify(s, peer, ZERO)
        a = Segment(ACCEPT, s.connection, self.id, s.source, window=8, options=[
            (ENDPOINT, credential(1, self.spki)), (NONCE, os.urandom(16)),
            (CHANNEL, at[0].channel)]).seal(self.key, h(data)).encode()
        context = joint_context(data, a)
        c = self.held[s.connection] = Held(Receiver(peer, self.id, s.connection, context,
                                                    self.perform), context, at)
        at[0].put(at[1], a)
        return c

    def attach(self, s, at) -> Held:
        c = self.held.get(s.connection)
        if c is None or c.receiver.peer != self.peers.get(s.source):
            raise Refused("nothing to attach")
        verify(s, c.receiver.peer, c.receiver.context)
        old, c.at = c.at, at
        if old:
            old[0].drop(old[1], MOVED)                  # one transport connection at a time
        c.acknowledged(s.ack)
        at[0].put(at[1], Segment(ATTACH, s.connection, self.id, s.source, ack=c.receiver.next - 1,
                                 window=8, options=[(CHANNEL, at[0].channel)]).seal(
                                     self.key, c.context).encode())
        return c

    def next(self, c: Held, data: bytes) -> None:
        s, _ = decode(data)
        got = c.receiver.receive(data)                  # raises before anything below is believed
        c.acknowledged(s.ack)
        if s.type == ACTION:
            if s.seq not in c.answers:
                c.seq += 1
                c.answers[s.seq] = c.seq, Segment(
                    OUTCOME, s.connection, self.id, s.source, seq=c.seq, ack=c.receiver.next - 1,
                    window=8, options=[(OUTCOME_OF, struct.pack("!QB", s.seq, got[0]))],
                    payload=got[1]).seal(self.key, c.context).encode()
            c.at[0].put(c.at[1], c.answers[s.seq][1])   # the same octets, however often asked
        elif s.type in (CLOSE, RESET):
            del self.held[s.connection]
            link, n = c.at
            if s.type == CLOSE:                         # each side ends its own direction
                c.seq += 1
                link.put(n, Segment(CLOSE, s.connection, self.id, s.source, seq=c.seq,
                                    ack=c.receiver.next - 1).seal(self.key, c.context).encode())
            link.lost(n)                                # what follows it is not looked at
            link.finish(n)


class Link(QuicConnectionProtocol):
    """One QUIC connection, seen by an accepter."""

    host: Host

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._quic._local_max_streams_uni.value = 0     # nothing travels on these
        self._quic._local_max_streams_bidi.value = OPENS
        self.streams, self.channel = {}, None
        self.may, self.since, self.wrong = float(OPENS), time.monotonic(), 0

    def quic_event_received(self, e):
        if isinstance(e, Q.HandshakeCompleted):
            self.channel = channel(self._quic)
        elif isinstance(e, Q.ConnectionTerminated):
            for n in list(self.streams):
                self.lost(n)
        elif isinstance(e, (Q.StreamDataReceived, Q.StreamReset)):
            if self.channel is None:                    # early data, whatever the library allows
                self.close(error_code=BAD_SEGMENT)
            elif not self.counted(e.stream_id):
                self.close(error_code=LIMIT)
            elif isinstance(e, Q.StreamReset):
                self.drop(e.stream_id, NO_ERROR)        # both directions, or it is never freed
            else:
                self.arrived(e.stream_id, e.data, e.end_stream)

    def counted(self, n) -> bool:
        """Streams that are opened and dropped are never many at once, so the limit on those
        at once does not stop them. This does."""
        if n not in self.streams:
            now = time.monotonic()
            self.may = min(OPENS, self.may + (now - self.since) * OPENS_AGAIN) - 1
            self.since = now
            if self.may < 0:
                return False
            self.streams[n] = [bytearray(), None]
        return True

    def arrived(self, n, data, end):
        st = self.streams[n]
        if st[0] is None:
            return
        st[0] += data
        try:
            while st[0] is not None and (d := whole(
                    st[0], MAX_HEADER + MAX_PAYLOAD if st[1] else FIRST_MOST)):
                if st[1] is None:
                    st[1] = self.host.first(d, (self, n))
                else:
                    self.host.next(st[1], d)
        except Refused:
            self.drop(n, BAD_SEGMENT)
            self.wrong += 1
            if self.wrong > PATIENCE:
                self.close(error_code=BAD_SEGMENT)
        if end:
            self.lost(n)
            self.finish(n)
        self.transmit()

    def lost(self, n):
        """The stream is over. Without CLOSE that says nothing about the XCP connection."""
        st = self.streams[n]
        c, st[0], st[1] = st[1], None, None
        if c and c.at == (self, n):
            c.at = None

    def stop(self):
        """Ask everybody here to go on somewhere else."""
        for n in [n for n, st in self.streams.items() if st[1]]:
            self.drop(n, STOPPING)

    def put(self, n, data):
        with contextlib.suppress(Exception):            # it is gone; the peer will ask again
            self._quic.send_stream_data(n, data)

    def finish(self, n):
        with contextlib.suppress(Exception):
            self._quic.send_stream_data(n, b"", end_stream=True)

    def drop(self, n, code):
        self.lost(n)
        with contextlib.suppress(Exception):
            self._quic.reset_stream(n, code)
            self._quic.stop_stream(n, code)
        self.transmit()


async def listen(host: Host, certificate, key, port=0, address="127.0.0.1", link=Link):
    """Serve `host`. No session tickets are given out, so there is no early data to refuse."""
    c = configuration(False)
    c.load_cert_chain(certificate, key)
    return await serve(address, port, configuration=c, retry=True,
                       create_protocol=type("Link", (link,), {"host": host}))


# ── the opener ─────────────────────────────────────────────────────────────

class Dial(QuicConnectionProtocol):
    """One QUIC connection, seen by an opener. Each XCP connection has a queue of its own."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.streams, self.ended = {}, None

    def quic_event_received(self, e):
        q = self.streams.get(getattr(e, "stream_id", None))
        if isinstance(e, Q.StreamDataReceived) and q:
            q[0] += e.data
            try:
                while d := whole(q[0], MAX_HEADER + MAX_PAYLOAD):
                    q[1].put_nowait(d)
            except Refused:
                self._quic.stop_stream(e.stream_id, BAD_SEGMENT)
                q[1].put_nowait(None)
            if e.end_stream:
                q[1].put_nowait(None)
        elif isinstance(e, Q.StreamReset) and q:
            q[1].put_nowait(e.error_code)
        elif isinstance(e, Q.ConnectionTerminated):
            self.ended = e
            for q in self.streams.values():
                q[1].put_nowait(None)

    def stream(self) -> int:
        n = self._quic.get_next_available_stream_id()
        self.streams[n] = [bytearray(), asyncio.Queue()]
        return n

    def put(self, n, data, end=False):
        self._quic.send_stream_data(n, data, end_stream=end)
        self.transmit()

    async def get(self, n, wait=10) -> bytes:
        d = await asyncio.wait_for(self.streams[n][1].get(), wait)
        if not isinstance(d, bytes):
            raise ConnectionError(f"the stream ended ({d})")
        return d


class Caller:
    """An opener's end of one XCP connection."""

    def __init__(self, key, peer_spki: bytes):
        self.key, self.spki, self.id = key, spki(key), endpoint_id(spki(key))
        self.peer, self.to = peer_spki, endpoint_id(peer_spki)
        self.cid, self.seq, self.kept, self.done = os.urandom(16), 0, {}, 0

    def hello(self, quic) -> bytes:
        return Segment(OPEN, self.cid, self.id, self.to, window=8, options=[
            (ENDPOINT, credential(1, self.spki)), (NONCE, os.urandom(16)),
            (CHANNEL, channel(quic._quic))]).seal(self.key, ZERO).encode()

    async def open(self, quic: Dial) -> "Caller":
        o = self.hello(quic)
        self.at = quic, quic.stream()
        self.at[0].put(self.at[1], o)
        d = await self.at[0].get(self.at[1])
        a, _ = decode(d)
        if (a.type, a.connection, a.source, a.option(CHANNEL)) != (
                ACCEPT, self.cid, self.to, channel(quic._quic)):
            raise Refused("this is not an answer to what was asked")
        verify(a, self.peer, h(o))
        self.context = self.theirs = joint_context(o, d)
        return self

    def action(self, payload: bytes) -> int:
        self.seq += 1
        self.kept[self.seq] = Segment(                  # stored before it is sent
            ACTION, self.cid, self.id, self.to, seq=self.seq, ack=self.done, window=8,
            payload=payload).seal(self.key, self.context).encode()
        return self.seq

    def send(self, n: int) -> None:
        self.at[0].put(self.at[1], self.kept[n])

    async def outcome(self, n: int) -> tuple[int, bytes]:
        while True:
            s, _ = decode(await self.at[0].get(self.at[1]))
            verify(s, self.peer, self.theirs)
            of, what = struct.unpack("!QB", s.option(OUTCOME_OF) or bytes(9))
            if s.type == OUTCOME and of == n:
                self.kept.pop(n, None)
                self.done = max(self.done, s.seq)
                return what, s.payload

    async def act(self, payload: bytes) -> tuple[int, bytes]:
        n = self.action(payload)
        self.send(n)
        return await self.outcome(n)

    async def attach(self, quic: Dial) -> None:
        """Go on over another transport connection, and send again what has no outcome."""
        self.at = quic, quic.stream()
        self.at[0].put(self.at[1], Segment(
            ATTACH, self.cid, self.id, self.to, ack=self.done, window=8,
            options=[(CHANNEL, channel(quic._quic))]).seal(self.key, self.context).encode())
        a, _ = decode(await self.at[0].get(self.at[1]))
        if (a.type, a.option(CHANNEL)) != (ATTACH, channel(quic._quic)):
            raise Refused("attach")
        verify(a, self.peer, self.theirs)
        for n in sorted(self.kept):
            self.send(n)

    def update(self, options) -> None:
        self.seq += 1
        d = Segment(5, self.cid, self.id, self.to, seq=self.seq, options=options).seal(
            self.key, self.context).encode()
        self.at[0].put(self.at[1], d)
        self.context = advance(self.context, d)

    async def close(self) -> None:
        self.seq += 1
        self.at[0].put(self.at[1], Segment(CLOSE, self.cid, self.id, self.to, seq=self.seq).seal(
            self.key, self.context).encode(), end=True)
        a, _ = decode(await self.at[0].get(self.at[1]))
        verify(a, self.peer, self.theirs)
        if a.type != CLOSE:
            raise Refused("close")


@contextlib.asynccontextmanager
async def dial(address, port, ca, name="localhost", **more):
    c = configuration(True, server_name=name, **more)
    if c.session_ticket:
        raise ValueError("resuming would allow early data")
    c.load_verify_locations(ca)
    async with connect(address, port, configuration=c, create_protocol=Dial) as d:
        yield d


if __name__ == "__main__":
    async def show(address, port, ca, alpn):
        c = QuicConfiguration(is_client=True, alpn_protocols=[alpn], server_name="localhost")
        c.load_verify_locations(ca)
        async with connect(address, int(port), configuration=c) as d:
            print(channel(d._quic).hex(), flush=True)
            r, w = await d.create_stream()
            w.write_eof()
            await r.read()
    asyncio.run(show(*sys.argv[2:]))
