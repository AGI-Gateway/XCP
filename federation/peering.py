"""
federation.peering — what a node has to remember, and whom it looks for, to stay a peer.

BINDINGS
--------
Peers refuse a certificate binding older than the newest one they have seen. The gateway
signed a new one, numbered 1, each time it started, so a renewed certificate had the same
number as the old one and the binding before it was never published. XCP_NODE_BINDINGS is
a file that keeps the count, and the previous binding, across restarts.

SEEDS
-----
XCP_SEED_PEERS names nodes to peer with at startup and to check again from then on. A
seed is a place to start and not an authority: it is verified like any stranger and gets
no more trust than one.

Status: XCP is a draft proposal.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Optional

from .identity import BindingSet, NodeIdentity, rotate

NO_FOOTPRINT = "0x" + "00" * 32
RENEW_BEFORE = 30 * 86400           # seconds of a binding's life left
_NAME = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])")


def hostname(text: str) -> str:
    """A bare public hostname in lower case, or ValueError. No port, path or address."""
    name = text.strip().lower().rstrip(".")
    if not _NAME.fullmatch(name):
        raise ValueError(f"{text[:80]!r} is not a bare hostname like gateway.example.org")
    return name


def own_footprint(declared: str, cert_path: str) -> str:
    """
    The footprint of the certificate this node serves. Worked out from the file where TLS
    ends here, so that it cannot be left behind by a renewal.
    """
    if not cert_path:
        return declared or NO_FOOTPRINT
    from security.xcpsec.mtls import cert_footprint_pem
    actual = cert_footprint_pem(Path(cert_path).read_bytes())
    if declared and declared.lower() != actual.lower():
        raise ValueError("XCP_NODE_CERT_FOOTPRINT is not the footprint of XCP_TLS_CERT; "
                         "leave it unset and it is worked out")
    return actual


def bindings_for(identity: NodeIdentity, footprint: str, *, domain: str, path: str = "",
                 now: Optional[int] = None) -> BindingSet:
    """
    This node's bindings, with a new one only if the certificate is new or the signature
    is running out. An unreadable file is an error: starting again at 1 would have every
    peer refuse this node as a replay.
    """
    if not path:
        return rotate(identity, footprint, domain=domain, now=now)
    f, had = Path(path), None
    if f.exists():
        had = BindingSet.from_dict(json.loads(f.read_text(encoding="utf-8")))
        if had.current.node_id.lower() != identity.node_id.lower():
            raise ValueError(f"{path} belongs to another node identity")
        c, t = had.current, now or int(time.time())
        if (c.cert_footprint.lower() == footprint.lower() and c.domain == domain
                and c.not_after - t > RENEW_BEFORE):
            return had
    new = rotate(identity, footprint, domain=domain, existing=had, now=now)
    tmp = f.with_name(f.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as out:
        json.dump(new.to_dict(), out)
        out.flush()
        os.fsync(out.fileno())
    os.replace(tmp, f)
    return new


def seeds_from(text: str, self_domain: str) -> list[tuple[str, str]]:
    """
    "use1.example, lab.example=https://10.0.0.5:8443" as (domain, gateway url) pairs.

    The node itself is left out, so that every node can be given the same list.
    """
    out: dict[str, str] = {}
    for part in filter(None, (p.strip() for p in text.split(","))):
        name, _, url = part.partition("=")
        name = hostname(name)
        out[name] = url.strip() or f"https://{name}"
    out.pop(self_domain.strip().lower(), None)
    return list(out.items())


__all__ = ["bindings_for", "hostname", "own_footprint", "seeds_from"]
