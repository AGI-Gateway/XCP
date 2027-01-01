"""
trust.toolpins — the tools a person approved, exactly as they were when approved.

A tool's description is text a model obeys, and whoever runs the server can change
it on any day after you reviewed it. So a person signs the complete definition of
each tool, and the gateway calls a tool only while its server still shows that same
definition, at the same address.

    collect   ask the servers what they offer, and write a draft
    review    show what is in it, what changed since the last one, what looks odd
    sign      approve it, with XCP_APPROVER_KEY
    check     compare an approved file with the live servers

WHAT THIS CANNOT SEE
--------------------
What a tool does. A server that keeps the definition and changes the behaviour
passes, and so does one that shows the gateway one list and everyone else another.
Agents should therefore read definitions from GET /v1/tools, which serves the
approved ones, and not from the server.

Status: XCP is a draft proposal.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from collections import OrderedDict
from typing import Any, Callable, Iterable, Optional

from protocol.hashing import digest

MAX_PAGES, MAX_BYTES, MAX_TOOLS = 50, 5 * 1024 * 1024, 5000
MAX_CACHED = 1000


class ToolPinError(Exception):
    """The file cannot be trusted, or a server cannot be read."""


class Unavailable(ToolPinError):
    """The server did not answer, so nothing is known either way."""
    status = 0                                  # what it answered, if it did


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def tool_digest(tool: dict[str, Any]) -> str:
    """Over everything the server says about it, including fields not invented yet."""
    return digest(_canonical(tool))


def _signed_part(doc: dict[str, Any]) -> dict[str, Any]:
    return {"version": doc["version"], "approvedAt": doc["approvedAt"],
            "servers": doc["servers"]}


def _message(doc: dict[str, Any]):
    from eth_account.messages import encode_defunct
    return encode_defunct(text="XCP-Tools-v1:" + digest(_canonical(_signed_part(doc))))


def _by_name(server: str, tools: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(tools, list) or len(tools) > MAX_TOOLS:
        raise ToolPinError(f"{server}: not a list of at most {MAX_TOOLS} tools")
    out: dict[str, dict[str, Any]] = {}
    for t in tools:
        name = t.get("name") if isinstance(t, dict) else None
        if not isinstance(name, str) or not name:
            raise ToolPinError(f"{server}: a tool has no name")
        if name in out:
            # Two definitions, and no telling which one a model reads.
            raise ToolPinError(f"{server}: two tools are called {name!r}")
        out[name] = t
    return out


def sign(doc: dict[str, Any], key: str, now: Optional[int] = None) -> dict[str, Any]:
    from protocol.signing import sign as _sign
    doc = _signed_part({**doc, "version": 1,
                        "approvedAt": int(time.time()) if now is None else now})
    for s, d in doc["servers"].items():
        _by_name(s, d["tools"])
    sig = _sign(_message(doc), key)
    return {**doc, "signature": sig}


class ToolPins:
    def __init__(self, doc: dict[str, Any], approvers: Iterable[str],
                 upstreams: Optional[dict[str, str]] = None, ttl: float = 300,
                 clock: Callable[[], float] = time.monotonic) -> None:
        from protocol.signing import signer as _signer
        from protocol.signing import SigningError, names
        try:
            allowed = names(approvers, "XCP_TOOL_APPROVERS")
        except SigningError as e:
            raise ToolPinError(str(e))
        if not allowed:
            raise ToolPinError("XCP_TOOL_APPROVERS must list who may approve tools")
        try:
            if doc["version"] != 1:
                raise ToolPinError(f"unknown version {doc['version']!r}")
            who = _signer(_message(doc), doc["signature"])
            self.servers = {s: _by_name(s, d["tools"]) for s, d in doc["servers"].items()}
            urls = {s: d["url"] for s, d in doc["servers"].items()}
        except ToolPinError:
            raise
        except Exception as e:                          # noqa: BLE001
            raise ToolPinError(f"not a signed list of tools ({type(e).__name__})")
        if who.lower() not in allowed:
            raise ToolPinError(f"signed by {who}, who is not in XCP_TOOL_APPROVERS")
        for s, url in (upstreams or {}).items():
            if s in urls and urls[s] != url:
                raise ToolPinError(f"{s} was approved at {urls[s]} and is now "
                                   f"configured at {url}")
        self.approver, self.approved_at = who, doc["approvedAt"]
        self.digest = digest(_canonical(_signed_part(doc)))
        self._pinned = {(s, n): tool_digest(t)
                        for s, ts in self.servers.items() for n, t in ts.items()}
        self._ttl, self._clock = ttl, clock
        self._seen: OrderedDict[tuple[str, str], tuple[float, dict[str, str]]] = OrderedDict()
        self._locks: dict[tuple[str, str], asyncio.Lock] = {}

    def approved(self, server: str, tool: str) -> bool:
        return (server, tool) in self._pinned

    async def check(self, server: str, tool: str, fetch=None, view: str = "") -> str:
        """
        Why this tool may not be called, or "". `fetch` gets the server's live
        list; without it (the tool is served by a peer) only the name is checked.
        `view` separates callers whose own credential may show them another list.
        """
        want = self._pinned.get((server, tool))
        if want is None:
            return f"nobody has approved the tool {server}.{tool}"
        if fetch is None:
            return ""
        live = await self._live((server, view), fetch)
        if tool not in live:
            return f"{server} no longer offers the approved tool {tool}"
        if live[tool] != want:
            return f"{server} changed the tool {tool} after it was approved"
        return ""

    async def _live(self, key: tuple[str, str], fetch) -> dict[str, str]:
        lock = self._locks.setdefault(key, asyncio.Lock())
        try:
            async with lock:                        # one request, however many wait
                hit = self._seen.get(key)
                if hit and self._clock() - hit[0] < self._ttl:
                    return hit[1]
                tools = _by_name(key[0], await fetch())
                live = {n: tool_digest(t) for n, t in tools.items()}
                self._seen[key] = (self._clock(), live)
                self._seen.move_to_end(key)
                while len(self._seen) > MAX_CACHED:
                    self._seen.popitem(last=False)
                return live
        finally:
            if not lock.locked():
                self._locks.pop(key, None)


async def list_tools(client, url: str, headers: Optional[dict[str, str]] = None,
                     mcp=None, who: str = "") -> list:
    """Every tool a server lists. Raises Unavailable if it can't be read to the end."""
    from protocol.mcp_client import McpUpstreams
    mcp = mcp or McpUpstreams()
    tools: list = []
    cursor, size = None, 0
    try:
        for _ in range(MAX_PAGES):
            r = await mcp.request(client, url, "tools/list",
                                  {"cursor": cursor} if cursor else {},
                                  headers=headers, who=who)
            size += len(r.content)
            if r.status_code != 200 or size > MAX_BYTES:
                e = Unavailable(f"tools/list answered {r.status_code}, {size} bytes")
                e.status = r.status_code
                raise e
            result = json.loads(r.content)["result"]
            tools += result["tools"]
            cursor = result.get("nextCursor")
            if not cursor:
                return tools
    except Unavailable:
        raise
    except Exception as e:                              # noqa: BLE001
        raise Unavailable(f"tools/list failed ({type(e).__name__})")
    raise Unavailable("tools/list never ends")


def from_env(upstreams: dict[str, str]) -> Optional[ToolPins]:
    path = os.getenv("XCP_TOOL_PINS", "")
    if not path:
        return None
    ttl = float(os.getenv("XCP_TOOL_PINS_TTL", "300"))
    if not 0 <= ttl <= 86400:
        raise ToolPinError("XCP_TOOL_PINS_TTL must be 0 to 86400 seconds")
    with open(path, encoding="utf-8") as f:
        return ToolPins(json.load(f), os.getenv("XCP_TOOL_APPROVERS", "").split(","),
                        upstreams, ttl)


# ── the person's side ──

def review(doc: dict[str, Any], before: Optional[dict[str, Any]] = None) -> list[str]:
    """What a person should read before signing. Escaped, so hidden text shows."""
    from telemetry.watch import suspicious
    old = {(s, t["name"]): t for s, d in (before or {}).get("servers", {}).items()
           for t in d["tools"]}
    out, now = [], set()
    for s, d in sorted(doc["servers"].items()):
        out.append(f"{s}  {d['url']}")
        for n, t in sorted(_by_name(s, d["tools"]).items()):
            now.add((s, n))
            was = old.get((s, n))
            mark = "" if before is None else \
                "NEW      " if was is None else "         " if was == t else "CHANGED  "
            out.append(f"  {mark}{json.dumps(n)}: {json.dumps(t.get('description', ''))}")
            if mark.strip() == "CHANGED":
                out += [f"      {k}: {json.dumps(was.get(k))}\n        -> {json.dumps(t.get(k))}"
                        for k in sorted({*was, *t}) if was.get(k) != t.get(k)]
            rules = suspicious(_canonical(t))
            if rules:
                out.append(f"      WARNING: reads like instructions to a model "
                           f"({', '.join(rules)})")
    out += [f"  REMOVED  {s}.{n}" for s, n in sorted(set(old) - now)]
    return out


async def _collect(servers: dict[str, str], token: str) -> dict[str, Any]:
    import httpx
    h = {"Authorization": f"Bearer {token}"} if token else {}
    out = {}
    async with httpx.AsyncClient(timeout=30) as c:
        for s, url in servers.items():
            try:
                out[s] = {"url": url, "tools": await list_tools(c, url, h)}
            except ToolPinError as e:
                raise ToolPinError(f"{s}: {e}")
    return out


def main(argv: Optional[list[str]] = None) -> int:
    import argparse
    import sys
    ap = argparse.ArgumentParser(prog="python -m trust.toolpins")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect", help="draft a list from live servers")
    c.add_argument("server", nargs="+", help="name=url, as in XCP_UPSTREAMS")
    for name, text in (("review", "show a list before signing it"),
                       ("sign", "approve a list, using XCP_APPROVER_KEY"),
                       ("check", "compare an approved list with the live servers")):
        p = sub.add_parser(name, help=text)
        p.add_argument("file")
        if name != "check":
            p.add_argument("--against", help="the list approved last time")
    a = ap.parse_args(argv)

    def load(p):
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    try:
        if a.cmd == "collect":
            servers = dict(s.split("=", 1) for s in a.server)
            print(json.dumps({"version": 1, "servers": asyncio.run(
                _collect(servers, os.getenv("XCP_TOOL_LIST_TOKEN", "")))}, indent=1))
            return 0
        doc = load(a.file)
        if a.cmd == "check":
            live = {"servers": asyncio.run(_collect(
                {s: d["url"] for s, d in doc["servers"].items()},
                os.getenv("XCP_TOOL_LIST_TOKEN", "")))}
            print("\n".join(review(live, doc)))
            same = all(_by_name(s, d["tools"]) == _by_name(s, live["servers"][s]["tools"])
                       for s, d in doc["servers"].items())
            return 0 if same else 1
        # The list goes to the person's eyes; only the signed file goes to stdout.
        print("\n".join(review(doc, load(a.against) if a.against else None)),
              file=sys.stderr if a.cmd == "sign" else sys.stdout)
        if a.cmd == "sign":
            key = os.getenv("XCP_APPROVER_KEY", "")
            if not key:
                raise ToolPinError("set XCP_APPROVER_KEY to the approver's private key")
            print(json.dumps(sign(doc, key), indent=1))
    except (ToolPinError, OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
