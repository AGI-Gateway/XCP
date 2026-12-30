"""
test_agent_addresses.py — what draft-agigateway-agent-addresses-00 promises.

    python tests/test_agent_addresses.py
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rfc"))

import agent_address as A  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

CARRIER, SHOP, AGENT, THIEF = (Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32)
                               for n in (1, 2, 3, 4))
NOW, LATER = 1_800_000_000, 1_900_000_000
BIG, SMALL = "64500-10.32.0.0/12", "64500-10.32.4.0/22"


def holds(route, net):
    return A.public(CARRIER) if route == 64500 else None


def refused(f, *a, why="", **k):
    try:
        f(*a, **k)
    except A.Refused as e:
        assert why in str(e), e
        return
    raise AssertionError("accepted")


class World:
    """A carrier with a Route Number, a shop with a part of it, and one of its agents."""

    def __init__(self):
        self.carrier = A.owner_record(CARRIER, [BIG], "Carrier", "https://c.example", LATER)
        self.shop = A.owner_record(SHOP, [SMALL], "Shop", "https://s.example", LATER,
                                   signer=CARRIER, parent=self.carrier)
        self.chain = [self.carrier, self.shop]
        self.out = A.Owner(SMALL, A.SECRET)
        self.name, self.address = self.out.new()
        self.it = A.instance_record(SHOP, self.shop, AGENT, b"p" * 32, NOW - 10, NOW + 9000)
        self.bound = A.binding(SHOP, self.it, self.address, NOW - 10, NOW + 3600)

    def check(self, **k):
        d = dict(chain=self.chain, instance=self.it, bound=self.bound, address=self.address,
                 peer_key=A.public(AGENT), holds=holds, now=NOW)
        return A.check(**{**d, **k})


def test_the_code_passes_its_own_checks():
    A.selftest()


def test_the_draft_prints_what_the_code_makes():
    xml = (ROOT / "rfc" / "draft-agigateway-agent-addresses-00.xml").read_text()
    out = subprocess.run([sys.executable, str(ROOT / "rfc" / "agent_address.py"), "vectors"],
                         capture_output=True, text=True, check=True).stdout
    assert out.strip() in xml


def test_an_agent_leads_to_who_answers_for_it():
    w = World()
    assert w.check() == w.it.id
    assert A.answers_for(w.chain, holds, NOW).body[3] == "Shop"
    assert w.out.whose(w.address) == w.name
    assert w.check(bound=None, address="203.0.113.9") == w.it.id    # behind a gateway


def test_an_address_is_not_an_identity():
    """Somebody else at the right address, and the right one at another address."""
    w = World()
    refused(w.check, peer_key=A.public(THIEF), why="not this instance")
    refused(w.check, address=w.out.new()[1], why="binding")
    refused(w.check, now=NOW + 3600, why="binding")


def test_an_address_that_comes_round_again_brings_nothing_with_it():
    """The same address, given to another instance in a later epoch."""
    w = World()
    used = {w.address: w.name}
    again = None
    while again is None:
        w.out.advance()
        for _ in range(500):
            n, a = w.out.new()
            if a in used:
                again = n
                break
    assert w.out.whose(w.address) == again != w.name
    # Asked about the time when it was the other's, the owner still knows.
    assert w.out.whose(w.address, epoch=w.name.count) == w.name
    other = A.instance_record(SHOP, w.shop, THIEF, b"p" * 32, NOW + 3600, NOW + 9000)
    b = A.binding(SHOP, other, w.address, NOW + 3600, NOW + 7200)
    got = w.check(instance=other, bound=b, peer_key=A.public(THIEF), now=NOW + 4000)
    assert got == other.id != w.it.id
    refused(w.check, bound=b, now=NOW + 4000, why="binding")        # the old one with the new


def test_two_copies_of_the_same_thing_are_two():
    """The same code, model and settings, started twice."""
    w = World()
    b = A.instance_record(SHOP, w.shop, THIEF, b"p" * 32, NOW - 10, NOW + 9000)
    assert b.body[3] == w.it.body[3] and b.id != w.it.id


def test_nobody_owns_what_the_registry_does_not_say():
    w = World()
    own = A.owner_record(THIEF, [BIG], "Thief", "x", LATER)
    refused(A.answers_for, [own], holds, NOW, why="registry")
    refused(A.answers_for, [w.shop], holds, NOW, why="registry")    # the end of a chain alone
    said = A.Statement(A.OWNER, {**w.carrier.body, 3: "Someone else"}, w.carrier.signature)
    refused(A.answers_for, [said], holds, NOW, why="registry")      # changed after signing
    for prefix in ("64500-10.48.0.0/12", "64501-10.32.4.0/22", "2001:db8::/64", "64500-10.0.0.0/8"):
        far = A.owner_record(SHOP, [prefix], "Shop", "x", LATER, signer=CARRIER, parent=w.carrier)
        refused(A.answers_for, [w.carrier, far], holds, NOW, why="did not give")
    mine = A.owner_record(THIEF, [SMALL], "Shop", "x", LATER, parent=w.carrier)
    refused(A.answers_for, [w.carrier, mine], holds, NOW, why="did not give")
    refused(A.answers_for, w.chain, holds, LATER, why="owner record")
    refused(A.answers_for, [], holds, NOW, why="no owner")
    refused(A.answers_for, w.chain * 2, holds, NOW, why="too many")


def test_an_owner_speaks_for_its_own_only():
    w = World()
    it = A.instance_record(THIEF, w.shop, THIEF, b"p" * 32, NOW - 10, NOW + 9000)
    refused(w.check, instance=it, peer_key=A.public(THIEF), why="instance record")
    b = A.binding(SHOP, w.it, "64500-10.47.0.1", NOW - 10, NOW + 3600)
    refused(w.check, bound=b, address="64500-10.47.0.1", why="binding")
    refused(w.check, bound=A.binding(THIEF, w.it, w.address, NOW - 10, NOW + 3600), why="binding")


def test_a_retired_instance_is_over():
    w = World()
    refused(w.check, revoked={w.it.id}, why="revoked")
    refused(w.check, revoked={w.shop.id}, why="revoked")
    refused(w.check, now=NOW + 9000, why="instance record")


def test_one_kind_of_statement_does_not_pass_for_another():
    w = World()
    wrong = A.Statement(A.INSTANCE, w.bound.body, w.bound.signature)
    assert w.bound.by(A.public(SHOP)) and not wrong.by(A.public(SHOP))


def test_a_machine_is_found_without_a_table():
    o = A.Owner("64500-10.32.0.0/12", A.SECRET)
    where = [A.shard(o.whose(o.prefix.text(o.tag(0, i))), o.bits, 3)
             for i in range(0, 1 << o.bits, 1 << o.bits - 5) if not setattr(o, "next", i + 1)]
    assert where == [n // 4 for n in range(32)]


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and callable(f)]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"  PASS {name}")
        except Exception as e:                          # noqa: BLE001
            print(f"  FAIL {name}: {type(e).__name__} {e}")
            failed += 1
    print(f"\n{len(tests) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
