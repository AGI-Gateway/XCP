"""
xcp_verifier.py — XCP Verifier Service (Python 3.11+)
=====================================================
The real session/mandate verifier the XCP wrapper calls when you set
XCP_VERIFY_URL. It replaces the wrapper's accept-any stub with the four
ERC-8004x checks, backed by an on-chain read against the Session Registry.

  wrapper ──POST /verify {footprint}──▶ verifier ──verifySession()──▶ chain
          ◀──{valid,agentId,mandateRoot,railsBitmap,revoked}──┘
  wrapper ──POST /mandate {footprint,proof,scope}──▶ verifier (protocol.mandate)

Endpoints:
  POST /verify    body {footprint}                  -> session binding
  POST /mandate   body {footprint, proof, scope}     -> {ok, reason}
  GET  /revoked/{session_id}                         -> {revoked}
  POST /admin/revoke/{footprint}                     -> push revocation (token)
  POST /admin/bind                                   -> seed a session (token)
  GET  /health

What's real here vs. still-stubbed:
  - REAL: the verification *logic* — footprint→binding lookup, mandate Merkle
    inclusion, EIP-712 signature recovery, scope coverage, expiry, revocation,
    short-TTL caching with on-chain invalidation hooks.
  - PLUGGABLE: the chain read. Set CHAIN_RPC + SESSION_REGISTRY to use a real
    web3 provider; otherwise an in-memory registry stands in (seed it via
    /admin/bind for local + CI testing). This keeps the service runnable
    offline while being a drop-in for production by changing two env vars.

Dependencies:
    pip install fastapi "uvicorn[standard]"
    pip install eth-account eth-utils   # EIP-712 recovery + keccak
    pip install web3                     # only if using a real CHAIN_RPC

Run:
    uvicorn xcp_verifier:app --host 0.0.0.0 --port 8500
    # then point the wrapper at it:
    XCP_VERIFY_URL=http://localhost:8500 UPSTREAM_URL=... uvicorn xcp_wrap:app

NOTE: ERC-8004x / XCP are draft proposals. The Session Registry ABI used
below matches the ISessionRegistry interface in the fork proposal; verify
against the deployed contract before production.
"""

from __future__ import annotations

import hmac
import json
import os
import sys
import time
from dataclasses import dataclass, field
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[2]))
from protocol.mandate import refusal, signers_from
from protocol.http_limits import BodyLimit
from protocol.identity import revocation_key

# Checking a signature is this service's whole job, so the libraries that do it are
# required. It used to run without them and wave every signature through.
import eth_account  # noqa: F401

CHAIN_ID = int(os.getenv("CHAIN_ID", "8453"))
CHAIN_RPC = os.getenv("CHAIN_RPC", "")            # e.g. https://sepolia.base.org
SESSION_REGISTRY = os.getenv("SESSION_REGISTRY", "")  # 0x... contract address
CACHE_TTL = int(os.getenv("XCP_CACHE_TTL", "30"))  # seconds (~block time)
ABI_PATH = os.getenv("SESSION_REGISTRY_ABI",
                     str(__import__("pathlib").Path(__file__).resolve().parent.parent
                         / "contracts" / "SessionRegistry.abi.json"))

# Set, a revocation told to one verifier is known to all of them and to the
# gateways. Without it, each replica has to be told.
SHARED = None
if os.getenv("XCP_SHARED_STATE", ""):
    from trust.shared import SharedBrakes, SharedStateDown, Store
    SHARED = SharedBrakes(Store(os.environ["XCP_SHARED_STATE"]))
    for _w in SHARED.store.check():
        print(f"[verifier] WARNING: {_w}", flush=True)

app = FastAPI(title="XCP Verifier", version="0.1.0-draft")
if SHARED is not None:
    @app.exception_handler(SharedStateDown)
    async def _shared_state_down(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse({"valid": False, "ok": False, "reason": str(exc)}, 503)
app.add_middleware(BodyLimit)


def _load_abi() -> list:
    """Load the Session Registry ABI from the contract artifact."""
    try:
        return json.loads(__import__("pathlib").Path(ABI_PATH).read_text())["abi"]
    except Exception:
        return SESSION_REGISTRY_ABI_FALLBACK


# ==========================================================================
# Session Registry binding (on-chain read, with in-memory fallback)
# ==========================================================================

@dataclass
class Binding:
    valid: bool
    agent_id: int
    mandate_root: str
    rails_bitmap: int
    not_after: int
    revoked: bool = False

    def to_json(self) -> dict:
        return {"valid": self.valid and not self.revoked
                and self.not_after > int(time.time()),
                "agentId": self.agent_id, "mandateRoot": self.mandate_root,
                "railsBitmap": self.rails_bitmap, "revoked": self.revoked}


# ISessionRegistry.verifySession ABI fallback (used only if the artifact file
# is missing; the canonical ABI lives in contracts/SessionRegistry.abi.json).
SESSION_REGISTRY_ABI_FALLBACK = [{
    "name": "verifySession", "type": "function", "stateMutability": "view",
    "inputs": [{"name": "certFootprint", "type": "bytes32"}],
    "outputs": [
        {"name": "valid", "type": "bool"},
        {"name": "agentId", "type": "uint256"},
        {"name": "mandateRoot", "type": "bytes32"},
        {"name": "railsBitmap", "type": "bytes32"},
    ],
}]


class Registry:
    """
    Reads session bindings. Uses web3 against SESSION_REGISTRY if CHAIN_RPC is
    set; otherwise an in-memory store seeded via /admin/bind (local + CI).
    """

    def __init__(self) -> None:
        self._mem: dict[str, Binding] = {}
        self._revoked: set[str] = set()        # session_ids revoked at runtime
        self._w3 = None
        self._contract = None
        if CHAIN_RPC and SESSION_REGISTRY:
            try:
                from web3 import Web3
                if CHAIN_RPC == "eth-tester":         # in-process EVM for tests
                    from web3 import EthereumTesterProvider
                    self._w3 = Web3(EthereumTesterProvider())
                else:
                    self._w3 = Web3(Web3.HTTPProvider(CHAIN_RPC))
                self._contract = self._w3.eth.contract(
                    address=Web3.to_checksum_address(SESSION_REGISTRY),
                    abi=_load_abi())
                print(f"[verifier] on-chain mode: {SESSION_REGISTRY} via {CHAIN_RPC}")
            except Exception as e:                # fall back to memory
                print(f"[verifier] web3 init failed ({e}); in-memory mode")
        else:
            print("[verifier] in-memory mode (set CHAIN_RPC + SESSION_REGISTRY "
                  "for on-chain)")

    def attach_web3(self, w3, address: str) -> None:
        """Inject a web3 instance + deployed address (used by the chain test)."""
        self._w3 = w3
        self._contract = w3.eth.contract(
            address=w3.to_checksum_address(address), abi=_load_abi())
        print(f"[verifier] on-chain mode (injected): {address}")

    def verify_session(self, footprint: str) -> Optional[Binding]:
        if self.is_revoked(footprint):
            # Before the chain is read: this node's own kill switch must work in
            # both modes, not report success and leave the session alive.
            return Binding(valid=False, agent_id=0, mandate_root="", rails_bitmap=0,
                           not_after=0, revoked=True)
        if self._contract is not None:
            try:
                fp = bytes.fromhex(footprint[2:] if footprint.startswith("0x")
                                   else footprint)
                if len(fp) > 32:
                    # Cutting it to fit would let a longer string name the
                    # same session.
                    return None
                fp = fp.rjust(32, b"\x00")
                valid, agent_id, root, rails = \
                    self._contract.functions.verifySession(fp).call()
                return Binding(
                    valid=valid, agent_id=int(agent_id),
                    mandate_root="0x" + bytes(root).hex(),
                    rails_bitmap=int.from_bytes(bytes(rails), "big"),
                    not_after=int(time.time()) + CACHE_TTL,
                    revoked=not valid)
            except Exception as e:
                print(f"[verifier] chain read failed: {e}")
                return None
        # in-memory
        return self._mem.get(footprint)

    def bind(self, footprint: str, agent_id: int, mandate_root: str,
             rails: int, ttl: int) -> Binding:
        b = Binding(valid=True, agent_id=agent_id, mandate_root=mandate_root,
                    rails_bitmap=rails, not_after=int(time.time()) + ttl)
        self._mem[footprint] = b
        return b

    def revoke(self, footprint: str) -> None:
        self._revoked.add(revocation_key(footprint))
        if SHARED is not None:
            SHARED.revoke(revocation_key(footprint))

    def is_revoked(self, footprint: str) -> bool:
        key = revocation_key(footprint)
        return key in self._revoked or (SHARED is not None and SHARED.is_revoked(key))


registry = Registry()


# ── short-TTL cache with explicit invalidation ───────────────────────────
_cache: dict[str, tuple[float, Binding]] = {}


def cached_verify(footprint: str) -> Optional[Binding]:
    now = time.time()
    if registry.is_revoked(footprint):
        return registry.verify_session(footprint)   # never from the cache
    if footprint in _cache:
        exp, b = _cache[footprint]
        if exp > now and not b.revoked:
            return b
    b = registry.verify_session(footprint)
    if b:
        _cache[footprint] = (now + CACHE_TTL, b)
    return b


def invalidate(footprint: str) -> None:
    _cache.pop(footprint, None)


# ==========================================================================
# Mandate verification (Merkle inclusion + EIP-712 sponsor signature)
# ==========================================================================

# The rules live in protocol.mandate, shared with the client that signs and the
# gateway that enforces. This service supplies what they need: the operator's
# trusted signers, and the mandate root its own registry holds for the session.
MANDATE_SIGNERS = signers_from(os.getenv("XCP_MANDATE_SIGNERS", ""))


# ==========================================================================
# Endpoints
# ==========================================================================

@app.post("/verify")
async def verify(request: Request) -> JSONResponse:
    """Session check the wrapper calls on every request."""
    body = await request.json()
    footprint = body.get("footprint", "")
    if not footprint:
        return JSONResponse({"valid": False, "reason": "no footprint"},
                            status_code=400)
    b = cached_verify(footprint)
    if not b:
        return JSONResponse({"valid": False, "reason": "no on-chain binding"})
    return JSONResponse(b.to_json())


@app.post("/mandate")
async def mandate(request: Request) -> JSONResponse:
    """
    Mandate gate the wrapper calls before a tool/agent/rail action.
    body: {footprint, scope, proof:{mandateId, delegator, agent, mandateScope[],
           notAfter, proof[], signature}}
    """
    body = await request.json()
    footprint = str(body.get("footprint", ""))
    # The root comes from this registry, never from the request: a caller who
    # could name the root could commit to its own mandate.
    b = cached_verify(footprint) if footprint else None
    if not b or not b.to_json()["valid"]:
        return JSONResponse({"ok": False, "reason": "no valid session for this agent"})
    why = refusal(body.get("proof"), footprint=footprint,
                  scope=str(body.get("scope", "")), signers=MANDATE_SIGNERS,
                  root=b.mandate_root, chain_id=CHAIN_ID)
    return JSONResponse({"ok": not why, "reason": why})


@app.get("/revoked/{session_id}")
async def is_revoked(session_id: str) -> dict:
    return {"sessionId": session_id, "revoked": registry.is_revoked(session_id)}


_ADMIN_TOKEN = os.getenv("XCP_ADMIN_TOKEN", "")
if not _ADMIN_TOKEN:
    print("[verifier] /admin/* is DISABLED: set XCP_ADMIN_TOKEN to enable it.",
          flush=True)


def _admin_denied(request: Request) -> Optional[JSONResponse]:
    """
    A 401 unless the caller holds the admin token. Without this, anyone who could
    reach the port could create a session for any agent, or end one.
    """
    hdr = request.headers.get("authorization", "")
    shown = hdr[7:] if hdr.lower().startswith("bearer ") else ""
    if _ADMIN_TOKEN and hmac.compare_digest(shown.encode(), _ADMIN_TOKEN.encode()):
        return None
    return JSONResponse({"error": "administrative endpoints require a bearer token; "
                                  "set XCP_ADMIN_TOKEN on the verifier"},
                        status_code=401)


@app.post("/admin/revoke/{footprint}")
async def admin_revoke(footprint: str, request: Request) -> dict:
    """Guardian/agent kill switch — revoke a session by footprint."""
    denied = _admin_denied(request)
    if denied is not None:
        return denied
    registry.revoke(footprint)
    invalidate(footprint)
    return {"revoked": footprint}


@app.post("/admin/bind")
async def admin_bind(request: Request) -> dict:
    """
    Seed an in-memory binding (local + CI only; no-op semantics in on-chain
    mode where bindings come from the contract). Lets tests run without a chain.
    """
    denied = _admin_denied(request)
    if denied is not None:
        return denied
    if registry._contract is not None:
        return JSONResponse({"error": "bindings come from the contract in on-chain "
                                      "mode"}, status_code=409)
    b = await request.json()
    binding = registry.bind(
        footprint=b["footprint"], agent_id=int(b.get("agentId", 42001)),
        mandate_root=b.get("mandateRoot", "0x" + "00" * 32),
        rails=int(b.get("railsBitmap", 0b0011)),
        ttl=int(b.get("ttl", 86400)))
    invalidate(b["footprint"])
    return {"bound": b["footprint"], "binding": binding.to_json()}


@app.get("/health")
async def health() -> dict:
    return {"ok": True, "mode": "on-chain" if registry._contract else "in-memory",
            "chain_id": CHAIN_ID}
