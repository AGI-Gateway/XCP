"""
trustfirewall.edge — when something in front of the firewall ends TLS.

The firewall has to know which certificate is on the connection. If it ends TLS itself it
can look. Behind a load balancer it cannot, and a header saying so is only as good as
whoever wrote it. So the edge SIGNS what it saw, for this one request and this one
firewall. Found by external review (XCP-EA-04).

    at the edge       headers = strip(request.headers)
                      headers[H_EDGE] = attest(EDGE_KEY, footprint=…, audience="fw-1", …)
    at the firewall   fw = TrustFirewall(edges=[EDGE_NAME], audience="fw-1")

The core gateway does not need this: it ends TLS itself and reads the certificate there.

Status: XCP is a draft proposal.
"""
from __future__ import annotations

import base64
import json
import secrets
import time
from typing import Iterable, Mapping, Optional

from protocol.hashing import digest
from protocol.signing import sign, signer
from .stateless import bind_digest, canonical

H_EDGE = "xcp-edge-attestation"
_PREFIX = "XCP-Edge-Attestation-v1:"
MAX_AGE = 30


class EdgeError(ValueError):
    """The request does not show which certificate the caller has."""


def _message(doc: dict):
    from eth_account.messages import encode_defunct
    return encode_defunct(text=_PREFIX + digest(canonical(doc)))


def strip(headers: Mapping[str, str]) -> dict[str, str]:
    """A client's headers without any that only the edge may set."""
    return {k: v for k, v in headers.items() if k.strip().lower().replace("_", "-") != H_EDGE}


def attest(key: str, *, footprint: str, audience: str, mcp_method: str, mcp_name: str = "",
           body: bytes = b"", now: Optional[int] = None) -> str:
    doc = {"footprint": footprint.lower(), "audience": audience, "at": now or int(time.time()),
           "bind": bind_digest(mcp_method, mcp_name, body), "nonce": secrets.token_hex(16)}
    doc["signature"] = sign(_message(doc), key)
    return base64.urlsafe_b64encode(canonical(doc)).decode().rstrip("=")


def footprint_from(header: str, *, edges: Iterable[str], audience: str, mcp_method: str,
                   mcp_name: str = "", body: bytes = b"", now: Optional[int] = None) -> str:
    """The certificate a trusted edge saw on this request. Raises EdgeError."""
    if not header:
        raise EdgeError("the edge did not say which certificate the caller has")
    try:
        doc = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))
        sig = doc.pop("signature")
        who = signer(_message(doc), sig)
        at, footprint = int(doc["at"]), str(doc["footprint"])
        audience_is, bind = doc["audience"], doc["bind"]
    except Exception:                                   # noqa: BLE001
        raise EdgeError("the edge attestation cannot be read") from None
    if who not in {e.lower() for e in edges}:
        raise EdgeError("the edge attestation is not signed by an edge this firewall trusts")
    if audience_is != audience:
        raise EdgeError("the edge attestation is for another firewall")
    if abs((now or int(time.time())) - at) > MAX_AGE:
        raise EdgeError("the edge attestation is out of date")
    if bind != bind_digest(mcp_method, mcp_name, body):
        raise EdgeError("the edge attestation is for another request")
    return footprint


__all__ = ["H_EDGE", "EdgeError", "attest", "footprint_from", "strip"]
