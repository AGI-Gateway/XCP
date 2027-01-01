"""
federation.node — a web of XCP nodes with no central authority.

An XCP node is one operator's gateway. A *federation* is what you get when nodes
verify each other directly instead of consulting a registry somebody owns. That
is the difference between an agent platform and an agentic internet: nobody has
to be asked for permission, and nobody can be de-listed.

WHAT A NODE NEEDS TO PROVE ITSELF
---------------------------------
Exactly what a website needs, and nothing more:

    a domain you control  +  a TLS certificate for it

The node's identity is the footprint of its certificate,
`keccak256(DER(cert))`, published at a well-known path on its own domain. A peer
verifies it by fetching that record over TLS *from that domain* and checking the
footprint matches the certificate the TLS handshake actually presented. If they
match, the domain owner published it — no third party consulted, no account
created, no registry queried.

BE HONEST ABOUT THE DEPENDENCIES
--------------------------------
"No centralised dependencies" is a claim worth stating precisely, because the
loose version is false.

Still depended on:
  · DNS — to resolve a domain to a host
  · Certificate authorities — to attest the domain↔key binding

Those are the web's existing trust roots. This design deliberately inherits them
rather than inventing a replacement, because an agentic internet that requires
its own naming system and its own PKI will not be adopted. They are federated,
not centralised: many registrars, many CAs, no single operator. You can narrow
them further with DANE/TLSA or a private CA inside a consortium.

NOT depended on:
  · any registry, index or directory that one party operates
  · any blockchain — chain anchoring is OPTIONAL and off by default
  · any vendor's API, account, key or approval
  · this project, its maintainers, or any of its infrastructure

A node that never talks to us works exactly as well as one that does. That is
the test of whether infrastructure is actually open.

TRUST THAT TRAVELS
------------------
Direct peering does not scale to a web — you cannot hand-verify thousands of
nodes. So trust propagates transitively, with two hard limits that make it safe:

    it DECAYS   — a peer-of-a-peer is never trusted more than the weakest link
    it is CAPPED — beyond a small hop count it converges to nothing

Without decay, transitive trust is a security hole: one compromised node would
launder trust to everything it vouches for. With decay, a chain of vouching gets
weaker with distance, exactly like it should.

Status: XCP and ERC-8004x are draft proposals.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field, asdict
from enum import IntEnum
from typing import Any, Optional
from protocol.hashing import digest

try:
    _ETH = True
except ImportError:                                   # pragma: no cover
    _ETH = False

NODE_RECORD_PATH = "/.well-known/xcp-node.json"
NODE_SPEC_VERSION = "0.1-draft"

# Transitive trust: how much of a peer's trust survives one extra hop, and how
# far it may travel at all. Both are deliberately conservative.
DECAY_PER_HOP = 0.5
MAX_HOPS = 3


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True,
                      ensure_ascii=False).encode("utf-8")


class FederationError(Exception):
    pass


class PeerTrust(IntEnum):
    """How a node came to trust a peer. Ascending."""
    UNKNOWN = 0      # seen, never verified
    VERIFIED = 1     # its node record matches the cert served from its domain
    PEERED = 2       # mutual: we verified it and it verified us
    ATTESTED = 3     # a peer we already trust has signed an attestation for it

    @property
    def label(self) -> str:
        return {0: "unknown", 1: "verified", 2: "peered", 3: "attested"}[int(self)]


# ── the node's own record ──────────────────────────────────────────────────

@dataclass
class NodeRecord:
    """
    What a node publishes at `/.well-known/xcp-node.json`. Self-describing, so a
    peer needs nothing but this file and the TLS connection that served it.
    """
    domain: str
    node_id: str                       # STABLE: keccak(long-lived public key).
                                       # Not the certificate — see identity.py.
    gateway_url: str
    spec_version: str = NODE_SPEC_VERSION
    mcp_spec: str = "2026-07-28"
    operator: str = "anonymous"
    # what this node is willing to do with peers
    accepts_peering: bool = True
    federates_catalogs: bool = True    # will ingest peers' ARD catalogs
    relays_revocations: bool = True    # will gossip revocations onward
    # optional, NOT required — a node with chain_id 0 federates normally
    chain_id: int = 0                  # 0 = no chain anchoring
    session_registry: str = ""
    node_registry: str = ""            # NodeRegistry address, if bonded
    bond_minor: int = 0                # stake backing this node's identity
    #: Which datacentre, region or zone this node is in. An opaque
    #: operator-chosen label; peers use it to prefer local routes and to
    #: enforce their own data-residency rules. Published because a peer cannot
    #: observe it, and trusted only as far as that: a node lying about its site
    #: mis-prices its own traffic, and residency is checked against the
    #: operator's permitted list rather than against this claim.
    site: str = ""
    #: Upstream server names this node can reach, so a peer that cannot reach
    #: one itself knows where to ask. An advertisement, not a grant: this node
    #: re-authorises every relayed call against its own ceiling.
    serves: list = field(default_factory=list)
    cluster_id: str = ""               # a root commits to the member set
    #: This node's membership proof, when it belongs to a private cluster. A
    #: claim carries a proof and nothing a peer would judge it by: the peer
    #: verifies it against the root in the charter the PEER holds, so a claim
    #: cannot assert the ground it is checked against. See federation/cluster.py.
    membership: Optional[dict] = None
    transport_price_minor: int = 0     # what this node charges per routed call
    accepts_paid_routing: bool = False
    seed_peers_extra: list = field(default_factory=list)
    # Signed statement binding the current TLS certificate to the stable
    # identity. Rotating a certificate republishes THIS, not the node id.
    protocol_versions: list = field(default_factory=list)
    features: list = field(default_factory=list)
    bindings: Optional[dict] = None
    cert_footprint: str = ""           # convenience mirror of bindings.current

    @property
    def sequence(self) -> int:
        return int(((self.bindings or {}).get("current") or {}).get("sequence", 0))
    seed_peers: list[str] = field(default_factory=list)   # domains, for bootstrap
    published_at: int = 0

    def __post_init__(self) -> None:
        # Advertise what we speak on EVERY construction path, not just the
        # helper: a record without versions silently disables negotiation.
        if not self.protocol_versions:
            try:
                from protocol import SUPPORTED
                self.protocol_versions = list(SUPPORTED)
            except Exception:
                pass
        if not self.features:
            try:
                from protocol import IMPLEMENTED
                self.features = sorted(f.value for f in IMPLEMENTED)
            except Exception:
                pass

    @property
    def bonded(self) -> bool:
        """A bonded node has something to lose, which is what makes transitive
        trust survive cheap identities."""
        return bool(self.node_registry) and self.bond_minor > 0

    def validate(self) -> list[str]:
        p = []
        if self.cert_footprint and self.bindings is None:
            p.append("cert_footprint present with no signed binding — a peer "
                     "cannot tell whether this identity really presents it")
        if self.accepts_paid_routing and not self.bonded:
            p.append("a node charging for routing must post a bond — otherwise "
                     "there is nothing to slash when it bills for traffic nobody sent")
        if self.transport_price_minor < 0:
            p.append("negative transport price")
        if not self.domain or "/" in self.domain:
            p.append("domain must be a bare hostname")
        if not self.node_id.startswith("0x") or len(self.node_id) < 34:
            p.append("node_id must be a 0x-prefixed certificate footprint")
        if not self.gateway_url.startswith("https://"):
            p.append("gateway_url must be https")
        return p

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"

    #: Everything a caller needs to negotiate a protocol version and work out
    #: what to prove, and nothing that describes this organisation's inside.
    #: Deliberately an allowlist: a denylist would leak every field added later.
    #: `site` and `serves` are deliberately NOT here. A stranger learning
    #: which datacentres exist and which vendor tools each can reach is handed
    #: the estate's egress map, which is the reconnaissance step before
    #: choosing what to attack.
    PUBLIC_FIELDS = ("domain", "spec_version", "mcp_spec", "protocol_versions",
                     "features", "accepts_peering", "cluster_id")

    def reduced(self) -> dict[str, Any]:
        """
        The record for a caller that has not proved membership.

        RFC 8615 is about the PATH being well-known, not about the response
        being identical for everyone, so gating is an authorisation split on
        one resource rather than a second, non-standard path -- a private
        federation should not need a discovery mechanism of its own.

        What is withheld is the topology: node_id, gateway_url, operator, the
        certificate bindings and the seed peers. A caller learns that a node
        is here, which protocol versions it speaks, and which cluster to prove
        membership of. It learns nothing it could use to map the estate.
        """
        d = asdict(self)
        out = {k: d[k] for k in self.PUBLIC_FIELDS if k in d}
        out["gated"] = True
        out["authentication"] = (
            "present XCP-Cluster-Access: a base64url ClusterAccess request "
            "signed by your node key, naming this domain as its audience")
        return out

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "NodeRecord":
        known = {f for f in NodeRecord.__dataclass_fields__}
        return NodeRecord(**{k: v for k, v in d.items() if k in known})


def build_node_record(domain: str, cert_pem: bytes, gateway_url: str,
                      **kw: Any) -> NodeRecord:
    """Build the record a node serves at its well-known path."""
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    der = x509.load_pem_x509_certificate(cert_pem).public_bytes(Encoding.DER)
    try:
        from protocol import SUPPORTED, IMPLEMENTED
        kw.setdefault("protocol_versions", list(SUPPORTED))
        kw.setdefault("features", sorted(f.value for f in IMPLEMENTED))
    except Exception:
        pass
    rec = NodeRecord(domain=domain, node_id=digest(der),
                     gateway_url=gateway_url,
                     published_at=int(time.time()), **kw)
    problems = rec.validate()
    if problems:
        raise FederationError("; ".join(problems))
    return rec


# ── peers ──────────────────────────────────────────────────────────────────

#: Seconds without a passed check: when to look again, when a peer stops being counted and
#: used, and when it is forgotten. It comes back the moment a check passes.
LOOK_AFTER, AWAY_AFTER, FORGET_AFTER = 600, 3600, 7 * 86400


@dataclass
class Peer:
    domain: str
    node_id: str
    gateway_url: str = ""
    trust: PeerTrust = PeerTrust.UNKNOWN
    hops: int = 1                      # 1 = direct
    weight: float = 1.0                # decayed trust weight
    introduced_by: str = ""            # which peer vouched, if transitive
    last_seen: int = 0
    revoked: bool = False
    away: bool = False                 # not found for AWAY_AFTER; see Federation.overdue
    sequence: int = 0          # highest binding sequence seen; blocks replay
    #: Where this peer says it is, and which upstream servers it says it can
    #: reach. Both are the peer's own assertions, taken from its record, and
    #: they are used only to decide where to TRY -- never as authority. A peer
    #: that over-claims gets asked and refuses; a peer that lies about its site
    #: mis-prices its own traffic, and residency is enforced against the
    #: operator's own list of permitted sites rather than against this.
    site: str = ""
    serves: list = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["trust"] = self.trust.label
        return d


@dataclass
class Attestation:
    """One node vouching for another. The unit of transitive trust."""
    subject_domain: str
    subject_node_id: str
    issuer_domain: str
    issuer_node_id: str
    trust: PeerTrust
    issued_at: int
    expires_at: int
    signature: str = ""

    def payload(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("signature", None)
        d["trust"] = int(self.trust)
        return d

    @property
    def att_digest(self) -> str:
        return digest(canonical(self.payload()))

    def expired(self, now: Optional[int] = None) -> bool:
        return (now or int(time.time())) > self.expires_at


# ── verification: the whole point ──────────────────────────────────────────

def protocol_incompatible(record: NodeRecord) -> Optional[str]:
    """
    Whether we can talk to this peer at all. Checked before peering so an
    incompatibility is a clear refusal rather than a mysterious failure on the
    first call.
    """
    if not record.protocol_versions:
        return None                      # legacy record; assume the baseline
    try:
        from protocol import compatible_with
    except Exception:
        return None
    ok, msg = compatible_with({"protocolVersions": list(record.protocol_versions)})
    return None if ok else msg


def verify_node_record(record: NodeRecord, tls_cert_der: bytes,
                       served_from_domain: str,
                       known_sequence: int = 0) -> list[str]:
    """
    Verify a peer with no third party involved.

    Three checks, all local:
      1. the record is well-formed
      2. the record was served from the domain it claims
      3. the node_id in the record matches the certificate the TLS handshake
         actually presented

    If all three hold, the domain owner published this record. That is the
    entire trust argument, and it is the same one the web already runs on.
    """
    problems = record.validate()
    incompat = protocol_incompatible(record)
    if incompat:
        problems.append(f"cannot federate: {incompat}")
    if served_from_domain.lower() != record.domain.lower():
        problems.append(
            f"record claims {record.domain} but was served from {served_from_domain}")
    actual = digest(tls_cert_der)

    if record.bindings:
        # Current model: a stable identity attesting to a rotating certificate.
        from .identity import BindingSet, accept
        try:
            bs = BindingSet.from_dict(record.bindings)
        except Exception as e:
            problems.append(f"malformed certificate binding: {e}")
            return problems
        ok, which, notes = accept(bs, tls_footprint=actual,
                                  expected_node_id=record.node_id,
                                  expected_domain=record.domain,
                                  known_sequence=known_sequence)
        if not ok:
            problems.extend(notes or ["certificate binding did not verify"])
        elif which == "previous":
            problems.extend([])          # accepted; rotation in progress
    elif actual.lower() != record.node_id.lower():
        # Legacy record: identity IS the certificate. Still verifiable, but it
        # cannot survive a renewal — flagged so operators migrate.
        problems.append("node_id does not match the certificate presented over "
                        "TLS (legacy record with no signed binding)")
    return problems


# ── the federation ─────────────────────────────────────────────────────────

@dataclass
class Federation:
    """
    One node's view of the web. Purely local: there is no shared state, no
    consensus, and no authority. Two nodes may legitimately disagree about who
    is trustworthy, and nothing breaks.

        fed = Federation(self_domain="node-a.example", self_node_id="0x…")
        fed.add_verified_peer("node-b.example", "0x…", "https://node-b.example")
        fed.ingest_attestation(att)          # b vouches for c
        fed.trust_of("node-c.example")       # transitive, decayed
    """
    self_domain: str
    self_node_id: str
    decay_per_hop: float = DECAY_PER_HOP
    max_hops: int = MAX_HOPS
    min_weight: float = 0.1              # below this, treat as unknown
    peers: dict[str, Peer] = field(default_factory=dict)
    revocations: set[str] = field(default_factory=set)   # node_ids

    # ---- direct peering ----
    def add_verified_peer(self, domain: str, node_id: str, gateway_url: str = "",
                          mutual: bool = False, now: Optional[int] = None,
                          sequence: int = 0, site: str = "",
                          serves: Optional[list] = None) -> Peer:
        if node_id.lower() in {r.lower() for r in self.revocations}:
            # Otherwise a revoked node undoes its revocation by introducing itself.
            raise FederationError("this node identity has been revoked")
        existing = self.peers.get(domain.lower())
        if existing and sequence and sequence < existing.sequence:
            raise FederationError(
                f"binding sequence {sequence} is older than the {existing.sequence} "
                "already seen — refusing a replayed certificate binding")
        p = Peer(domain=domain.lower(), node_id=node_id, gateway_url=gateway_url,
                 trust=PeerTrust.PEERED if mutual else PeerTrust.VERIFIED,
                 hops=1, weight=1.0, last_seen=now or int(time.time()),
                 sequence=max(sequence, existing.sequence if existing else 0),
                 site=site, serves=list(serves or []))
        self.peers[p.domain] = p
        return p

    def overdue(self, now: Optional[int] = None) -> list[Peer]:
        """
        The direct peers to look at again, after marking those gone for long as away and
        forgetting those gone for longer. A revoked peer is kept: it must stay known.
        """
        now = now or int(time.time())
        due = []
        for p in list(self.peers.values()):
            unseen = now - p.last_seen
            if p.hops != 1 or p.revoked or unseen < LOOK_AFTER:
                continue
            if unseen >= FORGET_AFTER:
                del self.peers[p.domain]
                continue
            p.away = unseen >= AWAY_AFTER
            due.append(p)
        return due

    def serving(self, server: str) -> list[Peer]:
        """
        Peers that advertise reaching `server`, live and verified.

        What a peer advertises decides where to TRY, not what is permitted.
        The peer re-authorises every relay against its own ceiling, so an
        over-claiming peer costs a round trip and a refusal rather than
        access.
        """
        return [p for p in self.peers.values()
                if not p.revoked and not p.away and p.trust >= PeerTrust.VERIFIED
                and server in (p.serves or [])]

    def note_rotation(self, domain: str, node_id: str, sequence: int) -> bool:
        """
        A peer rotated its certificate. Because identity is the stable key, this
        is a routine update rather than a new peer: trust, hops and any
        attestations that introduced them all survive.
        """
        p = self.peers.get(domain.lower())
        if p is None:
            return False
        if p.node_id.lower() != node_id.lower():
            return False           # different identity entirely, not a rotation
        if sequence <= p.sequence:
            return False           # replay or stale
        p.sequence = sequence
        p.last_seen = int(time.time())
        return True

    # ---- transitive trust ----
    def ingest_attestation(self, att: Attestation,
                           now: Optional[int] = None) -> Optional[Peer]:
        """
        Accept a vouching from a peer we already trust. Trust decays by hop, so a
        peer-of-a-peer is never trusted as much as a peer, and it can never
        exceed the trust we place in the introducer.
        """
        now = now or int(time.time())
        if att.expired(now):
            return None
        issuer = self.peers.get(att.issuer_domain.lower())
        if issuer is None or issuer.revoked:
            return None                       # we don't trust the introducer
        if att.subject_node_id in self.revocations:
            return None
        subject = att.subject_domain.lower()
        if subject == self.self_domain.lower():
            return None                       # ignore vouching for ourselves
        hops = issuer.hops + 1
        if hops > self.max_hops:
            return None
        weight = issuer.weight * self.decay_per_hop
        if weight < self.min_weight:
            return None
        existing = self.peers.get(subject)
        # a direct relationship always beats an introduced one
        if existing and existing.hops <= hops and existing.weight >= weight:
            return existing
        p = Peer(domain=subject, node_id=att.subject_node_id,
                 trust=min(PeerTrust.ATTESTED, att.trust), hops=hops,
                 weight=weight, introduced_by=att.issuer_domain,
                 last_seen=now)
        self.peers[subject] = p
        return p

    def bond_weight(self, bond_minor: int, floor: int = 0) -> float:
        """
        How much a bond may lift an introduced peer. Capped below 1.0 on purpose:
        money buys you a hearing, never the standing of a peer you verified
        yourself. Without that cap, a rich Sybil outranks a direct relationship.
        """
        if bond_minor <= floor:
            return 0.0
        import math
        return min(0.45, 0.15 * math.log10(1 + bond_minor / max(floor or 1, 1)))

    def trust_of(self, domain: str) -> tuple[PeerTrust, float]:
        p = self.peers.get(domain.lower())
        if p is None or p.revoked or p.node_id in self.revocations:
            return PeerTrust.UNKNOWN, 0.0
        return p.trust, p.weight

    # ---- revocation gossip (no chain required) ----
    def revoke(self, node_id: str) -> list[str]:
        """
        Mark a node revoked locally and return the peers to gossip it to.
        Without a chain, revocation is eventually-consistent: it spreads by
        gossip and is backstopped by short credential TTLs, so a compromised
        node ages out in seconds even if the gossip never reaches you.
        """
        self.revocations.add(node_id)
        for p in self.peers.values():
            if p.node_id == node_id:
                p.revoked = True
        return [p.gateway_url or p.domain for p in self.peers.values()
                if not p.revoked and p.trust >= PeerTrust.VERIFIED]

    def ingest_revocation(self, node_id: str, from_domain: str) -> bool:
        """Accept a revocation only from a peer we actually trust."""
        src = self.peers.get(from_domain.lower())
        if src is None or src.revoked or src.trust < PeerTrust.VERIFIED:
            return False
        self.revoke(node_id)
        return True

    # ---- views ----
    def reachable(self, min_trust: PeerTrust = PeerTrust.VERIFIED) -> list[Peer]:
        return sorted(
            (p for p in self.peers.values()
             if not p.revoked and not p.away and p.trust >= min_trust and p.weight >= self.min_weight),
            key=lambda p: (-p.weight, p.domain))

    def bootstrap_targets(self, record: NodeRecord) -> list[str]:
        """
        Joining without a central registry: start from any node you already know
        — a colleague's, a vendor's, one listed in an ARD catalog, one printed in
        a README. Seeds are a convenience, not an authority; a node with a
        different seed list reaches the same web.
        """
        return [d for d in record.seed_peers if d.lower() != self.self_domain.lower()]

    def summary(self) -> dict[str, Any]:
        return {
            "self": self.self_domain,
            "peers": sum(1 for p in self.peers.values() if not p.away),
            "direct": sum(1 for p in self.peers.values()
                          if p.hops == 1 and not p.revoked and not p.away),
            "away": sum(1 for p in self.peers.values() if p.away),
            "transitive": sum(1 for p in self.peers.values() if p.hops > 1 and not p.revoked),
            "revoked": sum(1 for p in self.peers.values() if p.revoked),
            "maxHops": self.max_hops,
            "decayPerHop": self.decay_per_hop,
            "chainRequired": False,
        }


__all__ = [
    "NodeRecord", "Peer", "Attestation", "Federation", "PeerTrust",
    "build_node_record", "verify_node_record", "digest", "canonical",
    "FederationError", "NODE_RECORD_PATH", "NODE_SPEC_VERSION",
    "DECAY_PER_HOP", "MAX_HOPS",
]
