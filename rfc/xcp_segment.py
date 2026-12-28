"""
Reference codec for draft-agigateway-agentproto-xcp-00.

It exists to check that the draft can be implemented as written, and to produce its
test vectors. It covers the segment format, the seal, the context digest, sequencing
and outcomes. It does not judge what is inside a layer: `check_layers` is where a
deployment plugs in its own verifiers. Keep it away from production traffic.

    python3 rfc/xcp_segment.py vectors      print the test vectors
    python3 rfc/xcp_segment.py selftest     run the checks
"""
from __future__ import annotations

import hashlib
import struct
import sys
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat, load_der_public_key)

VERSION = 1
OPEN, ACCEPT, ACTION, OUTCOME, UPDATE, QUERY, ATTACH, RESET, CLOSE, DATA = range(1, 11)
NAMES = dict(enumerate("OPEN ACCEPT ACTION OUTCOME UPDATE QUERY ATTACH RESET CLOSE DATA".split(), 1))
NUMBERED = {ACTION, OUTCOME, UPDATE, CLOSE, DATA}
F_NESTED = 0x80                                   # the payload is itself a segment

# options: layers first
ENDPOINT, ORGANISATION, PRINCIPAL, MANDATE, PURPOSE, INTENT, PATH = range(1, 8)
NONCE, OUTCOME_OF, REASON, CHANNEL, WANTED, DIALOG, EVIDENCE = range(16, 23)
OPTIONAL = 0x8000                                 # may be ignored if not understood
LAYERS = {ENDPOINT, ORGANISATION, PRINCIPAL, MANDATE, PURPOSE, INTENT, PATH}

NOT_RECEIVED, PERFORMED, NOT_PERFORMED, IN_PROGRESS, UNKNOWN, NO_RECORD = range(6)

FIXED = struct.Struct("!BBHI16sQQHH32s32s")       # 108 octets
SEAL = struct.Struct("!HH")
ED25519 = 1
MAX_PAYLOAD, MAX_HEADER = 1 << 24, 65535
ZERO = bytes(32)


class Refused(ValueError):
    """Anything a receiver answers with RESET, or by dropping the transport."""


def h(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def spki(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def endpoint_id(spki_der: bytes) -> bytes:
    return h(spki_der)


def credential(fmt: int, obj: bytes) -> bytes:
    return struct.pack("!H", fmt) + obj


@dataclass
class Segment:
    type: int
    connection: bytes
    source: bytes
    destination: bytes
    seq: int = 0
    ack: int = 0
    window: int = 0
    flags: int = 0
    options: list = field(default_factory=list)   # [(type, value)]
    payload: bytes = b""
    alg: int = ED25519
    signature: bytes = b""

    def header(self) -> bytes:
        opts = b"".join(struct.pack("!HH", t, len(v)) + v for t, v in self.options)
        size = FIXED.size + len(opts)
        if size > MAX_HEADER or len(self.payload) > MAX_PAYLOAD:
            raise Refused("too large")
        return FIXED.pack(VERSION << 4 | self.type, self.flags, size, len(self.payload),
                          self.connection, self.seq, self.ack, self.window, 0,
                          self.source, self.destination) + opts

    def sealed_over(self, context: bytes) -> bytes:
        return (b"XCP segment v1\0" + context + struct.pack("!H", self.alg)
                + h(self.header()) + h(self.payload))

    def seal(self, key: Ed25519PrivateKey, context: bytes) -> "Segment":
        self.signature = key.sign(self.sealed_over(context))
        return self

    def encode(self) -> bytes:
        return (self.header() + self.payload
                + SEAL.pack(self.alg, len(self.signature)) + self.signature)

    def option(self, kind: int) -> bytes | None:
        return next((v for t, v in self.options if t == kind), None)


def decode(data: bytes) -> tuple[Segment, int]:
    """One segment from the front of `data`, and how many octets it used."""
    if len(data) < FIXED.size:
        raise Refused("short")
    vt, flags, hlen, plen, cid, seq, ack, win, zero, src, dst = FIXED.unpack_from(data)
    if vt >> 4 != VERSION:
        raise Refused("version")
    if vt & 15 not in NAMES or flags & ~F_NESTED or zero:
        raise Refused("type, flags or reserved bits")
    if flags & F_NESTED and vt & 15 != DATA:
        raise Refused("type, flags or reserved bits")
    if hlen < FIXED.size or plen > MAX_PAYLOAD:
        raise Refused("length")
    end = hlen + plen
    if len(data) < end + SEAL.size:
        raise Refused("short")
    alg, slen = SEAL.unpack_from(data, end)
    if len(data) < end + SEAL.size + slen:
        raise Refused("short")
    options, at, last = [], FIXED.size, -1
    while at < hlen:
        if at + 4 > hlen:
            raise Refused("option")
        kind, size = struct.unpack_from("!HH", data, at)
        if at + 4 + size > hlen or kind & 0x7FFF <= last:
            raise Refused("option length, order or repetition")
        if kind not in LAYERS and kind not in range(NONCE, EVIDENCE + 1) and not kind & OPTIONAL:
            raise Refused("option not understood")
        options.append((kind, data[at + 4:at + 4 + size]))
        last, at = kind & 0x7FFF, at + 4 + size
    s = Segment(vt & 15, cid, src, dst, seq, ack, win, flags, options,
                data[hlen:end], alg, data[end + 4:end + 4 + slen])
    return s, end + 4 + slen


def verify(s: Segment, spki_der: bytes, context: bytes) -> None:
    if endpoint_id(spki_der) != s.source:
        raise Refused("source is not this key")
    key = load_der_public_key(spki_der)
    if s.alg != ED25519 or not isinstance(key, Ed25519PublicKey):
        raise Refused("algorithm")
    try:
        key.verify(s.signature, s.sealed_over(context))
    except InvalidSignature:
        raise Refused("seal") from None


def joint_context(open_: bytes, accept: bytes) -> bytes:
    return h(b"XCP context v1\0", h(open_), h(accept))


def advance(context: bytes, update: bytes) -> bytes:
    return h(b"XCP update v1\0", context, h(update))


class Receiver:
    """One direction of an open connection, as its receiver sees it."""

    def __init__(self, peer_spki: bytes, me: bytes, connection: bytes, context: bytes,
                 perform, check_layers=lambda s: None):
        self.peer, self.me, self.cid, self.context = peer_spki, me, connection, context
        self.perform, self.check_layers = perform, check_layers
        self.next, self.seen, self.outcomes = 1, {}, {}

    def forget(self, upto: int) -> None:
        """The peer has acknowledged these outcomes, so the records can go."""
        for n in [n for n in self.seen if n <= upto]:
            del self.seen[n]
            self.outcomes.pop(n, None)

    def receive(self, data: bytes):
        s, used = decode(data)
        if used != len(data):
            raise Refused("trailing octets")
        if s.connection != self.cid or s.destination != self.me:
            raise Refused("not this connection")
        if s.type in NUMBERED and s.seq in self.seen:
            # A retry is the same octets. Anything else is a second action in disguise.
            if self.seen[s.seq] != h(data):
                raise Refused("sequence number reused with different content")
            return self.outcomes.get(s.seq)
        if s.type in NUMBERED and s.seq < self.next:
            raise Refused("already handled, record gone")
        verify(s, self.peer, self.context)
        if s.type == QUERY:
            n = struct.unpack("!Q", (s.option(OUTCOME_OF) or b"")[:8])[0]
            return self.outcomes.get(n, (NOT_RECEIVED if n >= self.next else NO_RECORD, b""))
        if s.type not in NUMBERED:
            return None
        if s.seq != self.next:
            raise Refused("gap")
        self.check_layers(s)
        self.seen[s.seq], self.next = h(data), self.next + 1
        if s.type == UPDATE:
            self.context = advance(self.context, data)
        elif s.type == ACTION:
            self.outcomes[s.seq] = (IN_PROGRESS, b"")
            try:
                self.outcomes[s.seq] = (PERFORMED, self.perform(s))
            except TimeoutError:
                self.outcomes[s.seq] = (UNKNOWN, b"")
            return self.outcomes[s.seq]


# ── the example in the draft ───────────────────────────────────────────────

def cbor_text_map(pairs) -> bytes:
    """Enough deterministic CBOR for the intent: small integer keys, text or uint."""
    def head(major, n):
        if n < 24:
            return bytes([major << 5 | n])
        for ai, fmt, top in ((24, "!B", 1 << 8), (25, "!H", 1 << 16), (26, "!I", 1 << 32), (27, "!Q", 1 << 64)):
            if n < top:
                return bytes([major << 5 | ai]) + struct.pack(fmt, n)
    out = head(5, len(pairs))
    for k, v in sorted(pairs):
        out += head(0, k)
        out += head(0, v) if isinstance(v, int) else head(3, len(v.encode())) + v.encode()
    return out


def example():
    a, b = (Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32) for n in (1, 2))
    A, B = endpoint_id(spki(a)), endpoint_id(spki(b))
    cid = bytes(range(16))
    o = Segment(OPEN, cid, A, B, window=4, options=[
        (ENDPOINT, credential(1, spki(a))), (NONCE, b"\xa1" * 16)]).seal(a, ZERO)
    c = Segment(ACCEPT, cid, B, A, window=8, options=[
        (ENDPOINT, credential(1, spki(b))), (NONCE, b"\xb2" * 16)]).seal(b, h(o.encode()))
    ctx = joint_context(o.encode(), c.encode())
    intent = cbor_text_map([(1, "mcp:tools/invoice.pay"), (2, "billing"), (3, 1798761600), (4, 2)])
    act = Segment(ACTION, cid, A, B, seq=1, window=4, options=[(INTENT, credential(1, intent))],
                  payload=b'{"invoice":77,"cents":6000}').seal(a, ctx)
    out = Segment(OUTCOME, cid, B, A, seq=1, ack=1, window=8,
                  options=[(OUTCOME_OF, struct.pack("!QB", 1, PERFORMED))],
                  payload=b'{"receipt":9031}').seal(b, ctx)
    return a, b, ctx, [o, c, act, out]


def vectors():
    a, b, ctx, segs = example()
    print("source key seed      01 x 32\ndestination key seed 02 x 32")
    print("source endpoint\n  ", endpoint_id(spki(a)).hex())
    print("destination endpoint\n  ", endpoint_id(spki(b)).hex())
    print("context after OPEN and ACCEPT\n  ", ctx.hex())
    for s in segs:
        d = s.encode()
        print(f"{NAMES[s.type]}, {len(d)} octets, SHA-256\n   {h(d).hex()}")
    d = segs[2].encode().hex()
    print("ACTION in full")
    for i in range(0, len(d), 64):
        print("  ", d[i:i + 64])


def selftest():
    a, b, ctx, (o, c, act, out) = example()
    A, B = spki(a), spki(b)
    ran = []

    def rx(perform=lambda s: ran.append(s.seq) or b"ok", **kw):
        return Receiver(A, endpoint_id(B), o.connection, ctx, perform, **kw)

    def refused(f, why):
        try:
            f()
        except Refused as e:
            assert why in str(e), (why, str(e))
            return
        raise AssertionError("accepted: " + why)

    for s, k, x in ((o, A, ZERO), (c, B, h(o.encode())), (act, A, ctx), (out, B, ctx)):
        got, n = decode(s.encode())
        assert got == s and n == len(s.encode())
        verify(got, k, x)
    r, d = rx(), act.encode()
    assert r.receive(d) == (PERFORMED, b"ok") and r.receive(d) == (PERFORMED, b"ok")
    assert ran == [1], "a retry ran twice"
    other = Segment(ACTION, act.connection, act.source, act.destination, seq=1,
                    options=act.options, payload=b'{"invoice":78}').seal(a, ctx).encode()
    refused(lambda: r.receive(other), "reused")
    # every single bit flip is refused by a fresh receiver
    for i in range(len(d) * 8):
        t = bytearray(d)
        t[i // 8] ^= 1 << i % 8
        n = len(ran)
        refused(lambda: rx().receive(bytes(t)), "")
        assert len(ran) == n
    r.forget(1)
    n = len(ran)
    for old in (d, other):
        refused(lambda: r.receive(old), "record gone")
    assert len(ran) == n
    # sealed under another connection's context, by another key, or skipping one
    refused(lambda: Receiver(A, endpoint_id(B), o.connection, h(b"x"), None).receive(d), "seal")
    forged = Segment(**{**act.__dict__}).seal(b, ctx).encode()
    refused(lambda: rx().receive(forged), "seal")
    skip = Segment(ACTION, act.connection, act.source, act.destination, seq=2).seal(a, ctx).encode()
    refused(lambda: rx().receive(skip), "gap")
    # an update changes what later segments are sealed under
    r = rx()
    up = Segment(UPDATE, act.connection, act.source, act.destination, seq=1,
                 options=[(MANDATE, credential(2, b"{}"))]).seal(a, ctx).encode()
    r.receive(up)
    refused(lambda: r.receive(skip), "seal")
    good = Segment(ACTION, act.connection, act.source, act.destination, seq=2).seal(a, advance(ctx, up)).encode()
    assert r.receive(good)[0] == PERFORMED
    # outcomes that nobody knows, and asking without acting

    def lost(_):
        raise TimeoutError
    r = rx(lost)
    assert r.receive(d)[0] == UNKNOWN and r.receive(d)[0] == UNKNOWN
    ask = lambda n: Segment(QUERY, act.connection, act.source, act.destination, seq=2,
                            options=[(OUTCOME_OF, struct.pack("!QB", n, 0))]).seal(a, ctx).encode()
    assert r.receive(ask(1))[0] == UNKNOWN and r.receive(ask(9))[0] == NOT_RECEIVED
    r.forget(1)
    assert r.receive(ask(1))[0] == NO_RECORD
    # nested: the inner segment survives an outer one untouched
    g, k = (Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32) for n in (3, 4))
    outer = Segment(DATA, b"o" * 16, endpoint_id(spki(g)), endpoint_id(spki(k)), seq=1,
                    flags=F_NESTED, payload=d).seal(g, ctx).encode()
    inner = decode(outer)[0].payload
    assert rx().receive(inner) == (PERFORMED, b"ok")
    # options: unknown critical refused, unknown optional kept, repeats and disorder refused
    mk = lambda opts: Segment(ACTION, act.connection, act.source, act.destination, seq=1,
                              options=opts).seal(a, ctx).encode()
    refused(lambda: rx().receive(mk([(99, b"")])), "not understood")
    rx().receive(mk([(99 | OPTIONAL, b"")]))
    refused(lambda: rx().receive(mk([(INTENT, b""), (INTENT, b"")])), "repetition")
    refused(lambda: rx().receive(mk([(INTENT, b""), (MANDATE, b"")])), "order")
    print("ok")


if __name__ == "__main__":
    {"vectors": vectors, "selftest": selftest}[sys.argv[1] if sys.argv[1:] else "selftest"]()
