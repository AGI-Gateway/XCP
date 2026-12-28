"""
federation.statement — what became of a delegation, in the words of whoever did it.

A sender can prove that it was allowed to delegate. That the destination took the work, or
did it, only the destination can say, and an unsigned answer is the sender's word again
once it has been passed on. So the destination signs each step for one ticket, and the
sender's gateway reports a step only if that signature holds. Found by external review
(XCP-EA-05).

    authorized   this gateway permitted it                      its own journal
    delivered    the destination answered, and proved nothing   nothing more
    accepted     the destination took it on                     signed by the destination
    refused      the destination did not                        signed by the destination
    executed     the destination made the call                  signed, with the result's digest
    failed       it did not, or the tool said no                signed by the destination
    unknown      the answer was lost, or the call may have run  signed, if there was an answer

It is a statement and not a proof: it shows who said so. A destination can lie, and is then
the one that signed it. Whether the result is any good, and whether anyone was paid, are
other questions: see receipts.

Status: XCP is a draft proposal.
"""
from __future__ import annotations

import base64
import json
import time
from typing import Any, Optional

from protocol.hashing import digest
from protocol.signing import sign, signer
from .delegation import DelegationTicket, canonical
from .identity import node_id_from_address

#: What a destination may say, by which door the ticket came in.
ACCEPT_STATES = ("accepted", "refused")
RELAY_STATES = ("executed", "failed", "unknown", "refused")
HEADER = "XCP-Delegation-Statement"
_PREFIX = "XCP-Delegation-Statement-v1:"
_FIELDS = {"ticket", "state", "tier", "result", "by", "at"}


def ticket_digest(ticket: DelegationTicket) -> str:
    return digest(canonical([ticket.payload(), ticket.signature]))


def _message(doc: dict[str, Any]):
    from eth_account.messages import encode_defunct
    return encode_defunct(text=_PREFIX + digest(canonical(doc)))


def state(key: str, ticket: DelegationTicket, what: str, *, node_id: str, tier: str = "",
          result: Optional[bytes] = None, now: Optional[int] = None) -> dict[str, Any]:
    """Sign one step. `result` is the exact body that was sent back."""
    if what not in ACCEPT_STATES + RELAY_STATES:
        raise ValueError(f"{what!r} is not something a destination says")
    doc = {"ticket": ticket_digest(ticket), "state": what, "tier": tier, "by": node_id,
           "result": digest(result) if result is not None else "",
           "at": now or int(time.time())}
    return {**doc, "signature": sign(_message(doc), key)}


def problem(doc: Any, ticket: DelegationTicket, *, node_id: str,
            states: tuple[str, ...], result: Optional[bytes] = None) -> str:
    """Why this is not that node's word about this ticket, or ''."""
    if not isinstance(doc, dict) or set(doc) != _FIELDS | {"signature"}:
        return "the destination signed nothing"
    said = {k: doc[k] for k in _FIELDS}
    try:
        who = node_id_from_address(signer(_message(said), doc["signature"]))
    except Exception:                                   # noqa: BLE001
        return "the destination's signature cannot be read"
    if who.lower() != node_id.lower() or str(said["by"]).lower() != node_id.lower():
        return "it is not signed by the destination"
    if said["ticket"] != ticket_digest(ticket):
        return "it is about another ticket"
    if said["state"] not in states:
        return "it is not an answer to this"
    if result is not None and said["result"] != digest(result):
        return "it is about another result"
    return ""


def to_header(doc: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(canonical(doc)).decode().rstrip("=")


def from_header(value: str) -> Any:
    try:
        return json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))
    except ValueError:
        return None


__all__ = ["ACCEPT_STATES", "RELAY_STATES", "HEADER", "state", "problem", "ticket_digest",
           "to_header", "from_header"]
