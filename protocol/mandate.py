"""
protocol.mandate — one definition of a signed mandate, for everyone who reads one.

The client signed mandates, the verifier recovered the signature and compared it
with nothing, and the gateway never looked. An agent could write its own
permissions and all three agreed they were in order. This module is now the only
place a mandate is built or judged, so they cannot disagree again.

WHAT MAKES A MANDATE GOOD
-------------------------
  · it names the AGENT it was given to, by certificate footprint. Without that a
    signed mandate works for whoever is holding it.
  · its delegator signed exactly this content (EIP-712)
  · that delegator is TRUSTED: listed by the operator in XCP_MANDATE_SIGNERS, or
    committed to in the session's on-chain mandate root
  · it has a scope, and an expiry no more than 90 days away
  · its scope covers the action

A mandate cannot be withdrawn before it expires, so keep it short. To stop an
agent now, revoke its session.

    XCP_MANDATE_KEY=0x… python -m protocol.mandate sign \\
        --agent 0xFOOTPRINT --scope mcp:tools/search --hours 8

Status: XCP is a draft proposal.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from collections import OrderedDict
from typing import Any, Iterable, Optional

from .hashing import digest, keccak256

DEFAULT_CHAIN_ID = 8453
MAX_LIFETIME = 90 * 86400
MAX_SCOPES = 256
NO_ROOT = "0x" + "00" * 32

_FOOTPRINT = re.compile(r"^0x[0-9a-f]{64}$")


def signers_from(text: str) -> frozenset[str]:
    """Parse XCP_MANDATE_SIGNERS. A typo must not silently trust nobody."""
    out = set()
    for s in (x.strip().lower() for x in text.split(",")):
        if not s:
            continue
        if not re.match(r"^0x[0-9a-f]{40}$", s):
            raise ValueError(f"XCP_MANDATE_SIGNERS: {s!r} is not an address")
        out.add(s)
    return frozenset(out)


def scope_covers(granted: str, requested: str) -> bool:
    """`mcp:tools/research.*` covers `mcp:tools/research.fetch`."""
    if granted.endswith("*"):
        return requested.startswith(granted[:-1])
    return granted == requested


def _fields(m: dict[str, Any]) -> dict[str, Any]:
    return {"mandateId": m["mandateId"], "delegator": m["delegator"],
            "agent": m["agent"], "scope": m["mandateScope"],
            "notAfter": m["notAfter"]}


def leaf_of(m: dict[str, Any]) -> str:
    """What goes in the Merkle tree: a digest of the content, never a claim."""
    return digest(json.dumps(_fields(m), separators=(",", ":"),
                             sort_keys=True).encode())


def _typed(m: dict[str, Any], chain_id: int) -> dict[str, Any]:
    return {
        "types": {
            "EIP712Domain": [{"name": "name", "type": "string"},
                             {"name": "version", "type": "string"},
                             {"name": "chainId", "type": "uint256"}],
            "Mandate": [{"name": "mandateId", "type": "string"},
                        {"name": "delegator", "type": "string"},
                        {"name": "agent", "type": "string"},
                        {"name": "scope", "type": "string"},
                        {"name": "notAfter", "type": "uint64"}]},
        "primaryType": "Mandate",
        # Version 2: version 1 did not name the agent.
        "domain": {"name": "ERC8004x", "version": "2", "chainId": chain_id},
        "message": {**_fields(m), "scope": json.dumps(m["mandateScope"])}}


def sign(private_key: str, *, agent: str, scope: list[str], not_after: int,
         mandate_id: str, chain_id: int = DEFAULT_CHAIN_ID) -> dict[str, Any]:
    from eth_account import Account
    from eth_account.messages import encode_typed_data
    m: dict[str, Any] = {
        "mandateId": mandate_id, "delegator": Account.from_key(private_key).address,
        "agent": agent.lower(), "mandateScope": list(scope), "notAfter": not_after}
    bad = malformed(m)
    if bad:
        raise ValueError(bad)
    sig = Account.sign_message(encode_typed_data(full_message=_typed(m, chain_id)),
                               private_key=private_key).signature.hex()
    return {**m, "leaf": leaf_of(m), "proof": [],
            "signature": sig if sig.startswith("0x") else "0x" + sig}


def malformed(m: Any) -> str:
    """Why this is not a signable mandate, or ''."""
    if not isinstance(m, dict):
        return "mandate is not an object"
    if not all(isinstance(m.get(k), str) and m[k] for k in ("mandateId", "delegator")):
        return "mandate needs a mandateId and a delegator"
    if not (isinstance(m.get("agent"), str) and _FOOTPRINT.match(m["agent"])):
        return "mandate does not name the agent it was given to"
    scope = m.get("mandateScope")
    if not (isinstance(scope, list) and 0 < len(scope) <= MAX_SCOPES
            and all(isinstance(s, str) and s for s in scope)):
        return "mandateScope must be a non-empty list of scopes"
    if isinstance(m.get("notAfter"), bool) or not isinstance(m.get("notAfter"), int):
        return "mandate notAfter must be an integer"
    return ""


def _in_tree(leaf: str, proof: Any, root: str) -> bool:
    """Sorted-pair Merkle inclusion. An empty root commits to nothing."""
    try:
        want = bytes.fromhex(root.removeprefix("0x"))
        if len(want) != 32 or not any(want) or not isinstance(proof, list) \
                or len(proof) > 64:
            return False
        node = bytes.fromhex(leaf[2:])
        for p in proof:
            sib = bytes.fromhex(p.removeprefix("0x"))
            if len(sib) != 32:
                return False
            node = keccak256(node + sib if node <= sib else sib + node)
        return node == want
    except (ValueError, AttributeError, TypeError):
        return False


#: Who signed what was seen lately. An agent shows the same mandate with every call,
#: and recovering a signature costs more than every other check together.
_SIGNERS: OrderedDict[bytes, str] = OrderedDict()
MAX_REMEMBERED = 4096


def _signer(m: dict[str, Any], chain_id: int) -> str:
    """
    Who signed exactly this content, or "" if nobody did. Only that is remembered,
    under a digest of everything that decides it. Expiry, scope, agent and trust are
    judged afresh every time.
    """
    if len(m["signature"]) > 1024:
        return ""
    key = hashlib.sha256(json.dumps([chain_id, _fields(m), m["signature"]],
                                    sort_keys=True).encode()).digest()
    who = _SIGNERS.get(key)
    if who is None:
        from eth_account import Account
        from eth_account.messages import encode_typed_data
        try:
            who = Account.recover_message(
                encode_typed_data(full_message=_typed(m, chain_id)),
                signature=m["signature"]).lower()
        except Exception:                               # noqa: BLE001
            return ""                   # not remembered: a stranger can send any number
        if who != m["delegator"].lower():
            return who
        _SIGNERS[key] = who
        while len(_SIGNERS) > MAX_REMEMBERED:
            _SIGNERS.popitem(last=False)
    return who


def refusal(m: Any, *, footprint: str, scope: str, signers: Iterable[str] = (),
            root: str = "", chain_id: int = DEFAULT_CHAIN_ID,
            now: Optional[int] = None) -> str:
    """Why this mandate does not permit this agent this scope, or ''."""
    bad = malformed(m)
    if bad:
        return bad
    n = int(time.time()) if now is None else now
    if m["notAfter"] <= n:
        return "mandate expired"
    if m["notAfter"] > n + MAX_LIFETIME:
        return "mandate lasts longer than 90 days"
    if m["agent"] != footprint.lower():
        return "mandate was given to another agent"
    if not scope or not any(scope_covers(g, scope) for g in m["mandateScope"]):
        return f"scope {scope} not granted"
    if not (isinstance(m.get("signature"), str) and m["signature"]):
        return "mandate is not signed"
    who = _signer(m, chain_id)
    if not who:
        return "mandate signature is invalid"
    if who != m["delegator"].lower():
        return "mandate was not signed by its delegator"
    if who in signers or _in_tree(leaf_of(m), m.get("proof"), root):
        return ""
    return "mandate was signed by someone this node does not trust"


def main(argv: Optional[list[str]] = None) -> int:
    import argparse
    import secrets
    import sys
    ap = argparse.ArgumentParser(prog="python -m protocol.mandate")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sign", help="print a mandate signed with XCP_MANDATE_KEY")
    s.add_argument("--agent", required=True, help="the agent's certificate footprint")
    s.add_argument("--scope", action="append", required=True)
    s.add_argument("--hours", type=float, default=8)
    s.add_argument("--chain-id", type=int, default=DEFAULT_CHAIN_ID)
    a = ap.parse_args(argv)
    key = os.getenv("XCP_MANDATE_KEY", "")
    try:
        if not key:
            raise ValueError("set XCP_MANDATE_KEY to the delegator's private key")
        if not 0 < a.hours * 3600 <= MAX_LIFETIME:
            raise ValueError("--hours must be more than 0 and at most 2160")
        print(json.dumps(sign(key, agent=a.agent, scope=a.scope, chain_id=a.chain_id,
                              not_after=int(time.time() + a.hours * 3600),
                              mandate_id="m-" + secrets.token_hex(8)),
                         separators=(",", ":")))
    except ValueError as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
