"""
protocol.mcp_client — call a tool on any MCP server, whichever revision it speaks.

There are three kinds of server behind a gateway:

    modern   2026-07-28. No sessions: every request carries its own version.
    legacy   2025-11-25 and before. `initialize` first, then often a session id.
    plain    answers JSON-RPC and knows neither. XCP's own servers began this way.

The gateway used to assume the third kind, so ordinary MCP servers answered 406 or
"not initialized" and no tool behind them could be reached.

NEVER BY TRYING A CALL
----------------------
Which kind a server is gets settled with `server/discover` and `initialize`, which
do nothing. A tool call goes out once. It is sent again only after an answer that
says the server did not run it: an unknown session, or a header it wants filled in.

SESSIONS
--------
A legacy session belongs to one agent and one upstream credential, so what a server
remembers for one agent cannot reach another. The gateway tells servers it has no
client capabilities, so a server cannot ask the agent for anything mid-call.

Status: XCP is a draft proposal.
"""
from __future__ import annotations

import asyncio
import base64
import json
import re
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Optional

MODERN = "2026-07-28"
LEGACY = ("2025-11-25", "2025-06-18", "2025-03-26")
ACCEPT = "application/json, text/event-stream"
INFO = {"name": "xcp-gateway", "version": "0.1.0"}

HEADER_MISMATCH, UNSUPPORTED_VERSION = -32020, -32022
V_VERSION = "io.modelcontextprotocol/protocolVersion"
V_CLIENT = "io.modelcontextprotocol/clientInfo"
V_CAPS = "io.modelcontextprotocol/clientCapabilities"
V_SERVER = "io.modelcontextprotocol/serverInfo"
#: Which parameter each method repeats in the Mcp-Name header.
NAMED = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}

FORGET = 3600               # ask again what a server speaks: it may be upgraded
MAX_SESSIONS = 2000
WHOLE_CALL = 300            # seconds, however steadily an answer trickles in


class NotSent(Exception):
    """The server could not be talked to, and the call never left."""


# ── header values ──────────────────────────────────────────────────────────

_PLAIN = re.compile(r"^[\x21-\x7e]([\x20-\x7e]*[\x21-\x7e])?$")
_CODED = re.compile(r"^=\?base64\?(.*)\?=$")
_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


def header_value(text: str) -> str:
    if _PLAIN.match(text) and not _CODED.match(text):
        return text
    return "=?base64?" + base64.b64encode(text.encode()).decode() + "?="


def header_text(value: Optional[str]) -> Optional[str]:
    """What a header stands for, or None if it is missing or badly coded."""
    m = _CODED.match(value or "")
    if not m:
        return value
    try:
        return base64.b64decode(m[1], validate=True).decode()
    except ValueError:
        return None


def param_headers(schema: Any, args: Any) -> dict[str, str]:
    """Arguments a tool's schema asks to see repeated as Mcp-Param-* headers."""
    out: dict[str, str] = {}

    def walk(node: Any, value: Any, depth: int) -> None:
        props = node.get("properties") if isinstance(node, dict) else None
        if not isinstance(props, dict) or not isinstance(value, dict) or depth > 16:
            return
        for name, sub in props.items():
            v = value.get(name)
            if not isinstance(sub, dict) or v is None:
                continue
            tag = sub.get("x-mcp-header")
            if isinstance(tag, str) and _TOKEN.match(tag) and isinstance(v, (str, int)):
                text = str(v).lower() if isinstance(v, bool) else str(v)
                out["Mcp-Param-" + tag] = header_value(text)
            walk(sub, v, depth + 1)
    walk(schema, args, 0)
    return out


# ── answers ────────────────────────────────────────────────────────────────

def answer_of(response, rid: Any) -> Optional[dict[str, Any]]:
    """The JSON-RPC answer in a response, which may be JSON or an event stream."""
    kind = ""
    headers = getattr(response, "headers", None)
    if headers is not None:
        kind = str(headers.get("content-type", "") or "").lower()
    if not kind.startswith("text/event-stream"):
        try:
            d = json.loads(response.content)
        except (ValueError, RecursionError):
            return None
        return d if isinstance(d, dict) else None
    text = response.content.decode("utf-8", "replace").replace("\r\n", "\n")
    for event in text.split("\n\n"):
        data = "\n".join(line[5:].removeprefix(" ") for line in event.split("\n")
                         if line.startswith("data:"))
        if not data:
            continue
        try:
            d = json.loads(data)
        except (ValueError, RecursionError):
            continue
        # Notifications come first on the same stream and are not the answer.
        if isinstance(d, dict) and d.get("id") == rid and ("result" in d or "error" in d):
            return d
    return None


def _code(d: Optional[dict]) -> Any:
    e = d.get("error") if d else None
    return e.get("code") if isinstance(e, dict) else None


@dataclass
class Answer:
    status_code: int
    content: bytes
    headers: Any = field(default_factory=dict)


# ── the client ─────────────────────────────────────────────────────────────

@dataclass
class _Session:
    version: str
    id: str = ""
    used: int = 1               # request ids may not repeat within a session


class McpUpstreams:
    """What each server speaks, and the sessions open with those that need one."""

    def __init__(self, clock=time.monotonic) -> None:
        self._clock = clock
        self._kind: dict[str, tuple[float, str]] = {}
        self._sessions: OrderedDict[tuple[str, str], _Session] = OrderedDict()
        self._locks: dict[Any, asyncio.Lock] = {}
        self._params: OrderedDict[tuple[str, str], Any] = OrderedDict()

    async def request(self, client, url: str, method: str,
                      params: Optional[dict[str, Any]] = None, *,
                      headers: Optional[dict[str, str]] = None, who: str = "") -> Answer:
        """
        Send one request and return its answer as plain JSON with id 1. `who` keeps
        one agent's session apart from another's. Raises NotSent if it never left.
        """
        extra, params = dict(headers or {}), dict(params or {})
        # The key stands for this request. On a question asked first, a server that
        # honours keys would take the question for the call.
        quiet = {k: v for k, v in extra.items() if k.lower() != "idempotency-key"}
        kind = await self._speaks(client, url, quiet)
        async with asyncio.timeout(WHOLE_CALL):
            if kind == "modern":
                return await self._modern(client, url, method, params, extra, quiet)
            if kind == "legacy":
                return await self._legacy(client, url, method, params, extra, quiet, who)
            r = await client.post(url, json=_rpc(1, method, params),
                                  headers={"Accept": ACCEPT, **extra})
            return _plain(r, 1)

    # ── which kind ──
    async def _speaks(self, client, url: str, extra: dict[str, str]) -> str:
        known = self._kind.get(url)
        if known and self._clock() - known[0] < FORGET:
            return known[1]
        async with self._lock(url):
            known = self._kind.get(url)
            if known and self._clock() - known[0] < FORGET:
                return known[1]
            kind = await self._ask(client, url, extra)
            if kind:
                self._kind[url] = (self._clock(), kind)
            return kind or "plain"

    async def _ask(self, client, url: str, extra: dict[str, str]) -> str:
        try:
            r = await client.post(url, json=_rpc(1, "server/discover", _with_meta({})),
                                  headers=_modern_headers("server/discover", {}, extra))
            if r.status_code >= 500 and r.status_code != 501:
                raise NotSent(f"it answered {r.status_code} when asked what it speaks")
            d = answer_of(r, 1)
            result = d.get("result") if d else None
            offered = result.get("supportedVersions") if isinstance(result, dict) else None
            if isinstance(offered, list) and MODERN in offered:
                return "modern"
            r, d = await self._initialize(client, url, extra)
            if r.status_code in (401, 403, 429):
                return ""           # it would not say to this caller; learn nothing
        except NotSent:
            raise
        except Exception as e:                          # noqa: BLE001
            raise NotSent(f"{type(e).__name__}: {e}") from e
        result = d.get("result") if d else None
        return ("legacy" if isinstance(result, dict)
                and isinstance(result.get("protocolVersion"), str) else "plain")

    # ── 2026-07-28 ──
    async def _modern(self, client, url, method, params, extra, quiet) -> Answer:
        tool = str(params.get("name", ""))
        schema = self._params.get((url, tool)) if method == "tools/call" else None
        r = d = None
        for attempt in range(2):
            h = _modern_headers(method, params, extra)
            if schema is not None:
                h.update(param_headers(schema, params.get("arguments")))
            r = await client.post(url, json=_rpc(1, method, _with_meta(params)), headers=h)
            d = answer_of(r, 1)
            if attempt or method != "tools/call" or _code(d) != HEADER_MISMATCH:
                break
            # It wants an argument repeated in a header, and refused to run without.
            schema = await self._schema(client, url, tool, quiet)
            if schema is None:
                break
            self._params[url, tool] = schema
            while len(self._params) > MAX_SESSIONS:
                self._params.popitem(last=False)
        if _code(d) == UNSUPPORTED_VERSION:
            self._kind.pop(url, None)                   # not what it was; ask next time
        return _plain(r, 1, d)

    async def _schema(self, client, url, tool, extra) -> Any:
        cursor = None
        for _ in range(50):
            p = {"cursor": cursor} if cursor else {}
            r = await client.post(url, json=_rpc(1, "tools/list", _with_meta(p)),
                                  headers=_modern_headers("tools/list", p, extra))
            d = answer_of(r, 1)
            result = d.get("result") if d else None
            if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
                return None
            for t in result["tools"]:
                if isinstance(t, dict) and t.get("name") == tool:
                    return t.get("inputSchema")
            cursor = result.get("nextCursor")
            if not cursor:
                return None
        return None

    # ── before that ──
    async def _initialize(self, client, url, extra):
        r = await client.post(url, headers={"Accept": ACCEPT, **extra}, json=_rpc(
            1, "initialize", {"protocolVersion": LEGACY[0], "capabilities": {},
                              "clientInfo": INFO}))
        return r, (answer_of(r, 1) if r.status_code < 300 else None)

    async def _session(self, client, url, extra, who) -> _Session:
        key = (url, who)
        s = self._sessions.get(key)
        if s is None:
            async with self._lock(key):
                s = self._sessions.get(key)
                if s is None:
                    try:
                        s = await self._begin(client, url, extra)
                    except NotSent:
                        raise
                    except Exception as e:              # noqa: BLE001
                        raise NotSent(f"{type(e).__name__}: {e}") from e
                    self._sessions[key] = s
                    while len(self._sessions) > MAX_SESSIONS:
                        self._sessions.popitem(last=False)
        self._sessions.move_to_end(key)
        return s

    async def _begin(self, client, url, extra) -> _Session:
        r, d = await self._initialize(client, url, extra)
        result = d.get("result") if d else None
        version = result.get("protocolVersion") if isinstance(result, dict) else None
        if version not in LEGACY:
            self._kind.pop(url, None)
            raise NotSent(f"it did not agree on a version (HTTP {r.status_code}, {version!r})")
        s = _Session(version, str(r.headers.get("mcp-session-id") or ""))
        await client.post(url, headers=_legacy_headers(s, extra), json={
            "jsonrpc": "2.0", "method": "notifications/initialized"})
        return s

    async def _legacy(self, client, url, method, params, extra, quiet, who) -> Answer:
        for attempt in range(2):
            s = await self._session(client, url, quiet, who)
            s.used += 1
            rid = s.used
            r = await client.post(url, json=_rpc(rid, method, params),
                                  headers=_legacy_headers(s, extra))
            if not (s.id and r.status_code in (400, 404)):
                break
            # The server has forgotten the session, so it cannot have run this.
            if self._sessions.get((url, who)) is s:
                del self._sessions[url, who]
        return _plain(r, rid)

    def _lock(self, key: Any) -> asyncio.Lock:
        if len(self._locks) > MAX_SESSIONS:
            self._locks = {k: v for k, v in self._locks.items() if v.locked()}
        return self._locks.setdefault(key, asyncio.Lock())


def _rpc(rid: int, method: str, params: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}


def _with_meta(params: dict[str, Any]) -> dict[str, Any]:
    return {**params, "_meta": {**(params.get("_meta") or {}), V_VERSION: MODERN,
                                V_CLIENT: INFO, V_CAPS: {}}}


def _modern_headers(method: str, params: dict[str, Any],
                    extra: dict[str, str]) -> dict[str, str]:
    h = {**extra, "Accept": ACCEPT, "MCP-Protocol-Version": MODERN, "Mcp-Method": method}
    if method in NAMED:
        h["Mcp-Name"] = header_value(str(params.get(NAMED[method], "")))
    return h


def _legacy_headers(s: _Session, extra: dict[str, str]) -> dict[str, str]:
    h = {**extra, "Accept": ACCEPT, "MCP-Protocol-Version": s.version}
    if s.id:
        h["Mcp-Session-Id"] = s.id
    return h


def _plain(r, rid: int, d: Optional[dict] = None) -> Answer:
    """The same bytes where they already are plain JSON with id 1."""
    headers = getattr(r, "headers", None) or {}
    kind = str(headers.get("content-type", "") or "").lower()
    if rid == 1 and not kind.startswith("text/event-stream"):
        return Answer(r.status_code, r.content, headers)
    d = d if d is not None else answer_of(r, rid)
    if d is None:
        if r.status_code >= 400:
            return Answer(r.status_code, r.content, headers)
        raise ValueError("the server's answer has no response in it")
    if d.get("id") == rid:
        d["id"] = 1
    return Answer(r.status_code, json.dumps(d, ensure_ascii=False).encode(
        "utf-8", "surrogatepass"), headers)
