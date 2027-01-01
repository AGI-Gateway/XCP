"""
directory.check — look at a gateway from outside, the way a peer would.

The same steps as peering, from the same functions: the address has to be a public one,
redirects are not followed, the record has to claim the domain it came from, and its
signature has to cover the certificate on the live connection.

Status: XCP is a draft proposal.
"""
from __future__ import annotations

import asyncio
import json
from typing import Any
from urllib.parse import urlparse

from federation.node import NodeRecord, verify_node_record
from federation.peerfetch import (MAX_RECORD_BYTES, PeerFetchError, fetch_node_record,
                                  peer_certificate_der, peer_client)

from .book import Refused, Seen

WHOLE_CHECK = 30.0          # seconds for everything asked of one gateway


def _text(v: Any, most: int = 80) -> str:
    """A stranger's text: short, one line, and nothing that reorders what is around it."""
    return "".join(c for c in v if c.isprintable())[:most] if isinstance(v, str) else ""


async def _health(url: str) -> dict[str, Any]:
    async with peer_client(8.0) as hc:
        async with hc.stream("GET", url.rstrip("/") + "/health") as r:
            if r.status_code != 200:
                raise Refused(f"/health answered {r.status_code}")
            body = b""
            async for part in r.aiter_bytes():
                body += part
                if len(body) > MAX_RECORD_BYTES:
                    raise Refused("/health is too large")
    d = json.loads(body)
    if not isinstance(d, dict) or d.get("ok") is not True:
        raise Refused("/health does not say ok")
    return d


async def _inspect(domain: str, url: str, known_sequence: int) -> Seen:
    from security.xcpsec.egress import EgressDenied, check_url
    try:
        await asyncio.to_thread(check_url, url)
    except EgressDenied as e:
        raise Refused(f"its address may not be visited: {e}") from None
    try:
        got = await fetch_node_record(url)
        if got.status == 404:
            raise Refused("no XCP gateway answers there (/.well-known/xcp-node.json is not found)")
        if got.status != 200:
            raise Refused(f"/.well-known/xcp-node.json answered {got.status}")
        doc = json.loads(got.body)
        if not isinstance(doc, dict):
            raise Refused("its node record is not a JSON object")
        if doc.get("gated") and not doc.get("node_id"):
            raise Refused("its node record is private (see XCP_NODE_RECORD_PUBLIC)")
        rec = NodeRecord.from_dict(doc)
        if not rec.bindings:
            raise Refused("its node record has no signed certificate binding")
        der = await peer_certificate_der(url)
        problems = verify_node_record(rec, der, domain, known_sequence=known_sequence)
        if problems:
            raise Refused(f"its node record did not verify: {problems[0]}")
        if (urlparse(rec.gateway_url).hostname or "").lower() != (urlparse(url).hostname or ""):
            # Otherwise a listing for one domain could send agents to another, which
            # nothing here has looked at.
            raise Refused("its gateway_url is on another host; list that host instead")
        health = await _health(url)
    except Refused:
        raise
    except PeerFetchError as e:
        raise Refused(f"it could not be reached ({e})") from None
    except Exception as e:                              # noqa: BLE001
        raise Refused(f"its answer could not be used ({type(e).__name__})") from None
    registrar = health.get("registrar")
    ups = health.get("upstreams")
    purposes = type(health.get("purposes")) is int
    return Seen(
        node_id=rec.node_id, gateway_url=_text(rec.gateway_url, 300), sequence=rec.sequence,
        operator=_text(rec.operator), site=_text(rec.site),
        accepts_peering=rec.accepts_peering is True, posture=_text(health.get("posture"), 20),
        registrar=_text(registrar.get("kind") if isinstance(registrar, dict) else "", 20),
        purposes=purposes,
        # Heaven needs a token provider as well as purposes. Whether any work stands in
        # it is the judges' business and not visible from here.
        heaven=purposes and health.get("oauth") not in (None, "none configured"),
        upstreams=[_text(u, 40) for u in ups[:100] if _text(u, 40)]
        if isinstance(ups, list) else [])


async def inspect(domain: str, url: str, known_sequence: int = 0) -> Seen:
    try:
        return await asyncio.wait_for(_inspect(domain, url, known_sequence), WHOLE_CHECK)
    except asyncio.TimeoutError:
        raise Refused("it took too long to answer") from None


async def by_domain(domain: str, known_sequence: int = 0) -> Seen:
    return await inspect(domain, f"https://{domain}", known_sequence)
