"""
protocol.mcp_front — what an ordinary MCP client says to the gateway, and hears back.

Reads both ways of speaking MCP over HTTP: 2026-07-28, where every request carries
its version, and the older handshake. Decides nothing about what is allowed.

A refusal of a tool call is a tool result with `isError`, because that is what the
model reads. A protocol error is often shown to nobody, and an agent that is not told
why it was stopped tries again. Not knowing who the caller is stays an HTTP 401.

Not offered: resources, prompts, server-to-client requests, change notifications and
batches. A client's Mcp-Param-* headers are neither trusted nor passed on; the ones a
tool server needs are made again from the arguments that were checked.

Status: XCP is a draft proposal.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Optional

from starlette.responses import JSONResponse, Response

from .mcp_client import (HEADER_MISMATCH, INFO, LEGACY, MODERN, NAMED,
                         UNSUPPORTED_VERSION, V_CAPS, V_SERVER, V_VERSION, header_text)

#: In the range the specification leaves to implementations.
NOT_VERIFIED = -32010
RETRY_KEY, REFUSAL = "xcp/idempotency-key", "xcp/refusal"
UNREAD = "xcp/unread"            # servers missing from a list of tools, and why
_ONCE = ("mcp-protocol-version", "mcp-method", "mcp-name")


class Refused(Exception):
    def __init__(self, code: int, why: str, status: int = 400, rid: Any = None,
                 data: Any = None) -> None:
        super().__init__(why)
        self.code, self.why, self.status, self.id, self.data = code, why, status, rid, data


@dataclass
class Message:
    method: str
    id: Any                     # None for a notification
    params: dict[str, Any] = field(default_factory=dict)
    modern: bool = False
    retry_key: str = ""


def read(headers: Iterable[tuple[str, str]], body: dict[str, Any]) -> Message:
    """One message, or Refused if it is not one or its headers tell another story."""
    h: dict[str, str] = {}
    for k, v in headers:
        k = k.lower()
        if k in _ONCE and k in h:
            raise Refused(HEADER_MISMATCH, f"{k} is given twice")
        h[k] = v
    rid, method = body.get("id"), body.get("method")
    if body.get("jsonrpc") != "2.0" or not isinstance(method, str) or not method \
            or isinstance(rid, bool) or not isinstance(rid, (str, int, float, type(None))):
        raise Refused(-32600, "expected one JSON-RPC 2.0 request")
    accept = h.get("accept", "*/*")
    if not any(t in accept for t in ("application/json", "application/*", "*/*")):
        raise Refused(-32600, "answers are application/json; accept them", 406, rid)
    params = body.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise Refused(-32602, "params must be an object", 400, rid)
    meta = params.get("_meta")
    meta = meta if isinstance(meta, dict) else {}
    said = h.get("mcp-protocol-version")
    # Old revisions never put a version in the body, and new ones always do.
    modern = V_VERSION in meta or (said is not None and said not in LEGACY)
    if modern and rid is not None:
        if said is None or said != meta.get(V_VERSION, said):
            raise Refused(HEADER_MISMATCH, "MCP-Protocol-Version does not match the body",
                          400, rid)
        if said != MODERN:
            raise Refused(UNSUPPORTED_VERSION, "Unsupported protocol version", 400, rid,
                          {"supported": [MODERN, *LEGACY], "requested": said})
        if V_VERSION not in meta or not isinstance(meta.get(V_CAPS), dict):
            raise Refused(-32602, f"_meta needs {V_VERSION} and {V_CAPS}", 400, rid)
    # Something in front may have decided by the headers what this is, so where they
    # are given they must be true, in any revision.
    if h.get("mcp-method", None if modern and rid is not None else method) != method:
        raise Refused(HEADER_MISMATCH, "Mcp-Method does not match the body", 400, rid)
    if method in NAMED:
        name = params.get(NAMED[method])
        if (modern or "mcp-name" in h) and header_text(h.get("mcp-name")) != name:
            raise Refused(HEADER_MISMATCH, "Mcp-Name does not match the body", 400, rid)
    key = meta.get(RETRY_KEY, "")
    if not isinstance(key, str):
        raise Refused(-32602, f"{RETRY_KEY} must be text", 400, rid)
    return Message(method, rid, params, modern, key)


def failure(e: Refused, headers: Optional[dict[str, str]] = None) -> JSONResponse:
    keep = {k: v for k, v in (headers or {}).items()
            if k.lower() in ("www-authenticate", "retry-after")}
    return JSONResponse({"jsonrpc": "2.0", "id": e.id, "error": {
        "code": e.code, "message": e.why, **({"data": e.data} if e.data else {})}},
        status_code=e.status, headers=keep)


def result(msg: Message, body: dict[str, Any], info: dict[str, str] = INFO) -> JSONResponse:
    if msg.modern:
        body = {"resultType": "complete", **body}
        if msg.method != "tools/call":
            # What one agent may see is not what the next one may.
            body = {"ttlMs": 60_000, "cacheScope": "private", **body}
            meta = body.get("_meta")
            body["_meta"] = {**(meta if isinstance(meta, dict) else {}), V_SERVER: info}
    return JSONResponse({"jsonrpc": "2.0", "id": msg.id, "result": body})


def hello(msg: Message, info: dict[str, str] = INFO) -> JSONResponse:
    if msg.method == "ping":
        return JSONResponse({"jsonrpc": "2.0", "id": msg.id, "result": {}})
    if msg.method == "server/discover":
        return result(msg, {"supportedVersions": [MODERN, *LEGACY],
                            "capabilities": {"tools": {}}}, info)
    asked = msg.params.get("protocolVersion")
    return JSONResponse({"jsonrpc": "2.0", "id": msg.id, "result": {
        "protocolVersion": asked if asked in LEGACY else LEGACY[0],
        "capabilities": {"tools": {}}, "serverInfo": info}})


def answer(msg: Message, r: Response) -> Response:
    """The gateway's answer to a tool call, as an MCP client expects to read it."""
    try:
        d = json.loads(r.body)
    except (ValueError, RecursionError):
        d = None
    if isinstance(d, dict) and d.get("jsonrpc") == "2.0" and ("result" in d or "error" in d):
        d["id"] = msg.id
        if msg.modern and isinstance(d.get("result"), dict):
            d["result"].setdefault("resultType", "complete")
        out = Response(json.dumps(d, ensure_ascii=False).encode("utf-8", "surrogatepass"),
                       r.status_code, media_type="application/json")
    else:
        d = d if isinstance(d, dict) else {"error": f"the tool server answered {r.status_code}"}
        why = ": ".join(str(d[k]) for k in ("error", "reason") if d.get(k))
        wait = r.headers.get("retry-after")
        out = result(msg, {
            "content": [{"type": "text", "text": why + (
                f" Try again in {wait} seconds." if wait else "")}],
            "isError": True, "_meta": {REFUSAL: {"status": r.status_code, **d}}})
    for k, v in r.headers.items():
        if k.startswith(("xcp-", "idempotent-")) or k == "retry-after":
            out.headers[k] = v
    return out


def may_see(mandate: str, scope: str, covers: Callable[[str, str], bool]) -> bool:
    """
    Whether to show a tool. A courtesy, so that a model is not offered what it will be
    refused. The mandate is checked when a tool is called and not here.
    """
    try:
        scopes = json.loads(mandate)["mandateScope"] if mandate else ["*"]
        return any(isinstance(g, str) and covers(g, scope) for g in scopes)
    except (ValueError, KeyError, TypeError, RecursionError):
        return False
