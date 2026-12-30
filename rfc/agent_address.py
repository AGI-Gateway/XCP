"""
Reference code for draft-agigateway-agent-addresses-00.

    python rfc/agent_address.py selftest
    python rfc/agent_address.py vectors       the examples printed in the draft
    python rfc/agent_address.py measure       why the digits of pi are not the addresses

An owner has a prefix with a window of w bits after it. Each instance of an agent takes a
number in the current epoch, and a keyed shuffle turns the number into the window's bits.
Epochs never run out, so addresses don't either, and the window never grows.

For reading and testing. It keeps nothing on disk, which a real owner must.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import math
import sys
import time
from dataclasses import dataclass

LABEL = b"XCP agent address 1"
ROUNDS = 10
EPOCHS = 1 << 16                    # in one era
SMALLEST = 8                        # bits of window


class Refused(ValueError):
    pass


# ── pi ─────────────────────────────────────────────────────────────────────

def pi_block(n: int) -> bytes:
    """The 64 hexadecimal digits of the fraction of pi that start at digit 64n, computed on
    their own, without the ones before (Bailey, Borwein and Plouffe, 1997)."""
    if n < 0:
        raise Refused("era")
    d, bits = 64 * n, 256 + 64 + (64 * n).bit_length()
    one, total = 1 << bits, 0
    for a, m in ((4, 1), (-2, 4), (-1, 5), (-1, 6)):
        s = 0
        for k in range(d + 1):
            q = 8 * k + m
            s += (pow(16, d - k, q) << bits) // q
        for k in range(d + 1, d + bits // 4 + 1):
            s += (one >> 4 * (k - d)) // (8 * k + m)
        total += a * s
    return ((total % one) >> bits - 256).to_bytes(32, "big")


def pi_digits(count: int) -> str:
    """The first `count` hexadecimal digits of the fraction, all at once (Chudnovsky, 1988)."""
    bits = 4 * count + 64

    def split(a, b):
        if b - a == 1:
            p = (6 * a - 5) * (2 * a - 1) * (6 * a - 1) if a else 1
            q = a ** 3 * (640320 ** 3 // 24) if a else 1
            return p, q, p * (13591409 + 545140134 * a) * (-1) ** a
        m = (a + b) // 2
        p, q, t = split(a, m)
        p2, q2, t2 = split(m, b)
        return p * p2, q * q2, t * q2 + p * t2
    _, q, t = split(0, bits // 47 + 2)
    f = (q * 426880 * math.isqrt(10005 << 2 * bits) // t) & (1 << bits) - 1
    return f"{f >> 64:0{count}x}"


# ── the shuffle ────────────────────────────────────────────────────────────

def number(n: int) -> bytes:
    """An integer of any size: seven bits an octet, the high bit set on all but the last."""
    out = [n & 127]
    while n := n >> 7:
        out.append(n & 127 | 128)
    return bytes(reversed(out))


def epoch_key(secret: bytes, prefix: bytes, w: int, era: int, epoch: int) -> bytes:
    """HKDF (RFC 5869) with one block of output. The block of pi is the salt."""
    if len(secret) < 32:
        raise Refused("the owner's secret has at least 32 octets")
    if not 0 <= epoch < EPOCHS:
        raise Refused("epoch")
    info = b"".join((LABEL, bytes([len(prefix)]), prefix, bytes([w]), number(era),
                     epoch.to_bytes(2, "big")))
    prk = hmac.digest(pi_block(era), secret, "sha256")
    return hmac.digest(prk, info + b"\x01", "sha256")


def _pass(key: bytes, half: int, x: int, rounds) -> int:
    mask = (1 << half) - 1
    a, b = x >> half, x & mask
    for r in rounds:
        f = hmac.digest(key, bytes([r]) + b.to_bytes(4, "big"), "sha256")
        a, b = b, a ^ int.from_bytes(f[:4], "big") & mask
    return b << half | a


def shuffle(key: bytes, bits: int, x: int, back: bool = False) -> int:
    """A permutation of the numbers of `bits` bits. If `bits` is odd it works in one bit more,
    and repeats until the result fits."""
    half, order = (bits + 1) // 2, range(ROUNDS)
    while True:
        x = _pass(key, half, x, reversed(order) if back else order)
        if x < 1 << bits:
            return x


# ── addresses ──────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Prefix:
    """What an owner holds: part of the Local Addresses of a Route Number, or an IPv6 prefix."""
    route: int | None
    net: ipaddress.IPv4Network | ipaddress.IPv6Network

    @classmethod
    def parse(cls, text: str) -> "Prefix":
        r, dash, n = text.rpartition("-")
        net = ipaddress.ip_network(n)
        if (net.version == 4) != bool(dash) or dash and not 0 < int(r) < 1 << 32:
            raise Refused("a Route Number goes with a Local Address, and with nothing else")
        p = cls(int(r) if dash else None, net)
        if not SMALLEST <= p.w <= 64:
            raise Refused(f"a window has {SMALLEST} to 64 bits")
        return p

    @property
    def w(self) -> int:
        return self.net.max_prefixlen - self.net.prefixlen

    def octets(self) -> bytes:
        return (b"" if self.route is None else self.route.to_bytes(4, "big")
                ) + self.net.network_address.packed + bytes([self.net.prefixlen])

    def text(self, tag: int) -> str:
        a = self.net[tag]
        return str(a) if self.route is None else f"{self.route}-{a}"

    def tag(self, address: str) -> int:
        r, _, n = address.rpartition("-")
        a = ipaddress.ip_address(n)
        if (r or None) != (None if self.route is None else str(self.route)) or a not in self.net:
            raise Refused("not in this prefix")
        return int(a) - int(self.net.network_address)


@dataclass(frozen=True)
class Name:
    """Which use of which address. Together with the prefix it is never used twice, and the
    era can be any number, so names have no end."""
    era: int
    epoch: int
    index: int

    def __str__(self):
        return f"{self.era}.{self.epoch}.{self.index}"

    @property
    def count(self) -> int:
        return self.era * EPOCHS + self.epoch


class Owner:
    """Gives out addresses, and says whose one was."""

    def __init__(self, prefix: str, secret: bytes, epoch: int = 0):
        self.prefix, self.secret = Prefix.parse(prefix), secret
        self.epoch, self.next, self.keys = epoch, 0, {}
        self.bits = self.prefix.w - 1

    def _key(self, n: int) -> bytes:
        if n not in self.keys:
            self.keys = {k: v for k, v in self.keys.items() if k >= n - 1}
            self.keys[n] = epoch_key(self.secret, self.prefix.octets(), self.prefix.w,
                                     *divmod(n, EPOCHS))
        return self.keys[n]

    def tag(self, n: int, index: int) -> int:
        """One bit says whether the epoch is odd or even, the rest is the shuffled index."""
        if not 0 <= index < 1 << self.bits:
            raise Refused("index")
        return (n & 1) << self.bits | shuffle(self._key(n), self.bits, index)

    def new(self) -> tuple[Name, str]:
        while self.next < 1 << self.bits:
            i, self.next = self.next, self.next + 1
            t = self.tag(self.epoch, i)
            if 0 < t < (1 << self.prefix.w) - 1:        # all zeros and all ones mean other things
                return Name(*divmod(self.epoch, EPOCHS), i), self.prefix.text(t)
        raise Refused("this epoch has no more addresses; wait for the next")

    def advance(self) -> None:
        """The next epoch. The addresses of the one before the current one end here."""
        self.epoch, self.next = self.epoch + 1, 0

    def whose(self, address: str, epoch: int | None = None) -> Name:
        """The name behind an address: now, or as it was in a given epoch."""
        t = self.prefix.tag(address)
        n = self.epoch if epoch is None else epoch
        if t >> self.bits != n & 1:
            if epoch is not None or n == 0:
                raise Refused("not an address of that epoch")
            n -= 1                                      # given out before the last change
        i = shuffle(self._key(n), self.bits, t & (1 << self.bits) - 1, back=True)
        if n == self.epoch and i >= self.next:
            raise Refused("nobody has this address yet")
        return Name(*divmod(n, EPOCHS), i)


def shard(name: Name, bits: int, s: int) -> int:
    """Which of 2**s machines an instance is on, from its number alone."""
    return name.index >> bits - s


# ── who answers for it ─────────────────────────────────────────────────────
#
# Three signed statements: this owner has this prefix; this owner answers for this instance;
# this instance has this address until then. Each is a CBOR map in a COSE_Sign1.

def cbor(x) -> bytes:
    """Just enough of the deterministic encoding (RFC 8949, 4.2.1)."""
    def head(major, n):
        for size, code in ((0, n), (1, 24), (2, 25), (4, 26), (8, 27)):
            if n < (24 if size == 0 else 1 << 8 * size):
                return bytes([major << 5 | code]) + (n.to_bytes(size, "big") if size else b"")
        raise Refused("too large")
    if x is None:
        return b"\xf6"
    if isinstance(x, int):
        return head(0, x) if x >= 0 else head(1, -1 - x)
    if isinstance(x, bytes):
        return head(2, len(x)) + x
    if isinstance(x, str):
        return head(3, len(x.encode())) + x.encode()
    if isinstance(x, (list, tuple)):
        return head(4, len(x)) + b"".join(map(cbor, x))
    return head(5, len(x)) + b"".join(k + v for k, v in sorted(
        (cbor(k), cbor(v)) for k, v in x.items()))


OWNER, INSTANCE, BINDING = 1, 2, 3
ED25519 = cbor({1: -19})                # RFC 9864
MOST_STEPS = 3


@dataclass(frozen=True)
class Statement:
    kind: int
    body: dict
    signature: bytes = b""

    def _signed(self) -> bytes:
        return cbor(["Signature1", ED25519, LABEL + bytes([self.kind]), cbor(self.body)])

    def sign(self, key) -> "Statement":
        return Statement(self.kind, self.body, key.sign(self._signed()))

    def by(self, public: bytes) -> bool:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        try:
            Ed25519PublicKey.from_public_bytes(public).verify(self.signature, self._signed())
            return True
        except (InvalidSignature, ValueError):
            return False

    @property
    def id(self) -> bytes:
        return hashlib.sha256(bytes([self.kind]) + cbor(self.body)).digest()


def public(key) -> bytes:
    return key.public_key().public_bytes_raw()


def owner_record(key, prefixes, name, contact, until, signer=None, parent=None) -> Statement:
    """`signer` is whoever holds the larger prefix, or the owner itself at the top."""
    return Statement(OWNER, {
        1: [[p.route, p.net.network_address.packed, p.net.prefixlen]
            for p in map(Prefix.parse, prefixes)],
        2: public(key), 3: name, 4: contact, 5: until, 6: parent.id if parent else None}
    ).sign(signer or key)


def instance_record(owner_key, owner: Statement, instance_key, properties, since, until,
                    parent=None) -> Statement:
    """`properties` is a digest of what it was made of: code, model, settings."""
    return Statement(INSTANCE, {1: owner.id, 2: public(instance_key), 3: properties, 4: since,
                                5: until, 6: parent}).sign(owner_key)


def binding(owner_key, instance: Statement, address: str, since, until) -> Statement:
    return Statement(BINDING, {1: instance.id, 2: address, 3: since, 4: until}).sign(owner_key)


def _inside(small: list, large: list) -> bool:
    n = [ipaddress.ip_network((a, p)) for _, a, p in (small, large)]
    return small[0] == large[0] and n[0].version == n[1].version and n[0].subnet_of(n[1])


def answers_for(chain: list[Statement], holds, now: int) -> Statement:
    """The owner at the end of a chain that begins with someone who holds the number itself.
    `holds(route or None, network)` gives the key that the registry's own signature names."""
    if not 0 < len(chain) <= MOST_STEPS:
        raise Refused("no owner, or too many steps to one")
    above = None
    for o in chain:
        if o.kind != OWNER or o.body[5] <= now:
            raise Refused("owner record")
        if above is None:
            if o.body[6] is not None or not o.by(o.body[2]) or not all(
                    holds(r, ipaddress.ip_network((a, p))) == o.body[2] for r, a, p in o.body[1]):
                raise Refused("the registry does not say that this owner has the prefix")
        elif o.body[6] != above.id or not o.by(above.body[2]) or not all(
                any(_inside(x, y) for y in above.body[1]) for x in o.body[1]):
            raise Refused("the owner above did not give this away")
        above = o
    return above


def check(chain, instance, bound, address, peer_key, holds, now, revoked=frozenset()) -> bytes:
    """Whether the peer that has shown it holds `peer_key`, and came from `address`, is an
    instance someone answers for. Gives its identifier. What it may do is another question."""
    owner = answers_for(chain, holds, now)
    if {o.id for o in chain} & revoked or instance.id in revoked:
        raise Refused("revoked")
    if (instance.kind != INSTANCE or instance.body[1] != owner.id
            or not instance.by(owner.body[2]) or not instance.body[4] <= now < instance.body[5]):
        raise Refused("instance record")
    if instance.body[2] != peer_key:
        raise Refused("the peer is not this instance")
    if bound is not None:                               # behind a gateway there is none to check
        r, _, n = address.rpartition("-")
        where = [int(r) if r else None, ipaddress.ip_address(n).packed,
                 ipaddress.ip_address(n).max_prefixlen]
        if (bound.kind != BINDING or bound.body[1] != instance.id or bound.body[2] != address
                or not bound.by(owner.body[2]) or not bound.body[3] <= now < bound.body[4]
                or not any(_inside(where, p) for p in owner.body[1])):
            raise Refused("binding")
    return instance.id


# ── what the draft prints, and what it claims ──────────────────────────────

SECRET = bytes(range(32))
EXAMPLES = ["64500-10.32.0.0/12", "2001:db8:0:a1::/64"]


def vectors() -> str:
    out = ["Owner secret  " + SECRET[:16].hex(), "              " + SECRET[16:].hex(), ""]
    for era in (0, 1, 1000):
        b = pi_block(era).hex()
        out += [f"Era {era:<9} {b[:32]}", f"              {b[32:]}"]
    for p in EXAMPLES:
        out += ["", f"Prefix        {p}"]
        for era, epoch, index in ((0, 0, 0), (0, 0, 1), (0, 1, 0), (0, 1, 1), (1000, 7, 42)):
            o = Owner(p, SECRET, era * EPOCHS + epoch)
            out.append(f"  {Name(era, epoch, index)!s:<11} "
                       f"{o.prefix.text(o.tag(o.epoch, index))}")
    return "\n".join(out)


def selftest() -> None:
    # pi, two ways that share nothing, and as Blowfish begins
    d = pi_digits(64 * 40)
    assert d.startswith("243f6a8885a308d313198a2e03707344a4093822299f31d0")
    for n in (0, 1, 2, 7, 39):
        assert pi_block(n).hex() == d[64 * n:64 * n + 64], n
    assert [number(n).hex() for n in (0, 127, 128, 16384)] == ["00", "7f", "8100", "818000"]

    # the shuffle is one, for odd and even sizes, and can be undone
    for bits in (7, 8, 11, 12):
        k = hashlib.sha256(bytes([bits])).digest()
        got = [shuffle(k, bits, i) for i in range(1 << bits)]
        assert sorted(got) == list(range(1 << bits))
        assert all(shuffle(k, bits, y, back=True) == i for i, y in enumerate(got))

    # every address of an epoch is different, and none is confused with the epoch before
    o = Owner("64500-192.0.2.0/24", SECRET)
    before: dict = {}
    names = set()
    for _ in range(6):
        now = {}
        for _ in range(126):
            n, a = o.new()
            assert a not in now and a not in before and n not in names
            now[a] = n
            names.add(n)
        for a, n in {**before, **now}.items():
            assert o.whose(a) == n
        before = now
        o.advance()
    assert len(names) == 6 * 126 > 256                  # more than the window has

    # when it is used up it says so
    try:
        while True:
            o.new()
    except Refused as e:
        assert "no more" in str(e)
    assert o.next == 128

    # another secret, prefix or epoch gives another order
    same = [Owner(p, s, e).tag(e, 5) for p, s, e in (
        ("64500-10.32.0.0/12", SECRET, 4), ("64501-10.32.0.0/12", SECRET, 4),
        ("64500-10.48.0.0/12", SECRET, 4), ("64500-10.32.0.0/12", SECRET[::-1], 4),
        ("64500-10.32.0.0/12", SECRET, 6))]
    assert len(set(same)) == 5
    for bad in ("10.0.0.0/8", "64500-2001:db8::/64", "64500-10.0.0.0/25", "2001:db8::/48",
                "0-10.0.0.0/8"):
        try:
            Prefix.parse(bad)
        except Refused:
            continue
        raise AssertionError(bad)


def measure() -> dict:
    """What happens if the digits themselves are used."""
    digits = pi_digits(1 << 20)
    r: dict = {"digits searched": len(digits)}

    # 1. Name an address by where it is in pi. How long is the name?
    for w in (8, 12, 16):
        where, h = {}, w // 4
        for i in range(len(digits) - h + 1):
            v = digits[i:i + h]
            if v not in where:
                where[v] = i
                if len(where) == 1 << w:
                    break
        assert len(where) == 1 << w
        r[f"{w} bits: mean bits of the position"] = round(
            sum(max(1, i.bit_length()) for i in where.values()) / len(where), 1)
        r[f"{w} bits: bits of the furthest"] = max(where.values()).bit_length()

    # 2. Take addresses from pi in order. When is one given out twice?
    for w in (16, 20, 24, 32):
        seen, h = {}, w // 4
        for n in range(len(digits) // h):
            v = digits[n * h:n * h + h]
            if v in seen:
                r[f"{w} bits: first repeat after"] = n
                break
            seen[v] = n
        else:
            r[f"{w} bits: no repeat among"] = n + 1

    # 3. What a block costs, far out.
    for n in (0, 100, 1000, 10000):
        t = time.perf_counter()
        pi_block(n)
        r[f"block {n}: seconds"] = round(time.perf_counter() - t, 4)
    r["years to era 100, at an hour an epoch"] = round(100 * EPOCHS / 8766)
    return r


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else "selftest"
    if what == "vectors":
        print(vectors())
    elif what == "measure":
        for k, v in measure().items():
            print(f"{k:<42} {v}")
    else:
        selftest()
        print("ok")
