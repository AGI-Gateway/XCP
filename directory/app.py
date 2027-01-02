"""
directory.app — the public list of gateways, for people and for programs.

    GET  /             the page; Markdown or JSON if that is what is asked for
    GET  /v1/nodes     the same as JSON, readable from any web page
    POST /v1/nodes     {"domain": "gateway.example.org"}: check it now and list it
    GET  /v1/checks    how the integrations did in synthetic checks (directory/monitor.py)
    POST /v1/checks    a signed report from one of the agents that make them
    POST /mcp          the same as an MCP server, open to anyone (directory/agents.py)
    GET  /health

    ROLE=directory XCP_DIRECTORY_NODES=use1.example,eun1.example ./entrypoint.sh

Nothing in XCP depends on this service. A gateway peers, verifies and serves the same
whether it is listed here or not. See README.md.

Status: XCP is a draft proposal.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import time
from collections import OrderedDict, deque
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from federation.peering import hostname
from protocol import mcp_front as M
from protocol.http_limits import BodyLimit
from protocol.http_timeouts import address_of
from protocol.notice import privacy_notice

from trust.vouch import DIRECTORY as KEYS_AT

from . import agents as G
from . import monitor as H
from .book import LIVE, Book, Entry, Refused
from .check import by_domain
from .guide import NAME_SOON
from .page import render

NAME = os.getenv("XCP_DIRECTORY_NAME", "XCP gateway directory")
EVERY = int(os.getenv("XCP_DIRECTORY_INTERVAL", "120"))
if EVERY < 10:
    raise RuntimeError("XCP_DIRECTORY_INTERVAL must be at least 10 seconds")
FOUNDING = [hostname(d) for d in os.getenv("XCP_DIRECTORY_NODES", "").split(",") if d.strip()]
DOMAIN = hostname(os.environ["XCP_DIRECTORY_DOMAIN"]) if os.getenv("XCP_DIRECTORY_DOMAIN") else ""
BOOK = Book(by_domain, FOUNDING, os.getenv("XCP_DIRECTORY_FILE", ""), base=DOMAIN)
URL = os.getenv("XCP_DIRECTORY_URL", "").rstrip("/")
PRIVACY = privacy_notice()
_checkers = os.getenv("XCP_DIRECTORY_CHECKERS", "")
CHECKS = (H.Checks(_checkers, URL, os.environ["XCP_DIRECTORY_FILE"] + ".checks"
                   if os.getenv("XCP_DIRECTORY_FILE") else "") if _checkers else None)


def _proofs(text: str) -> dict[str, str]:
    """
    {name: text} to show under /.well-known/. A marketplace gives its publisher a token, or
    the publisher a public key to it, and looks for it here to see that both are the same.
    """
    try:
        said = json.loads(text or "{}")
    except ValueError:
        said = None
    if not isinstance(said, dict) or not all(
            re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", k) and isinstance(v, str) and 0 < len(v) <= 4096
            for k, v in said.items()):
        raise RuntimeError('XCP_DIRECTORY_PROOFS must be JSON such as {"openai-apps-challenge": "token"}')
    return said


PROOFS = _proofs(os.getenv("XCP_DIRECTORY_PROOFS", ""))
#: The logo in a browser's tab, in the two forms that browsers ask for.
ICONS = {name: (Path(__file__).with_name(name).read_bytes(), kind)
         for name, kind in (("favicon.ico", "image/x-icon"), ("icon.png", "image/png"))}

#: Each join makes this service visit an address a stranger chose.
EACH, ALL, WINDOW = 5, 60, 60.0

SAFE = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; "
                                   "form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
        "Strict-Transport-Security": "max-age=31536000"}

app = FastAPI(title="XCP Directory", version="0.7.4", docs_url=None, redoc_url=None,
              openapi_url=None)
app.add_middleware(BodyLimit)

_asked: "OrderedDict[str, deque]" = OrderedDict()
_task = None


def _too_often(request: Request) -> bool:
    now, who = time.monotonic(), address_of(request.client)
    for key, most in ((who, EACH), ("*", ALL)):
        seen = _asked.setdefault(key, deque())
        _asked.move_to_end(key)
        while seen and now - seen[0] > WINDOW:
            seen.popleft()
        if len(seen) >= most:
            return True
        seen.append(now)
    while len(_asked) > 10_000:
        _asked.popitem(last=False)
    return False


async def _keep_looking() -> None:
    while True:
        try:
            await BOOK.refresh()
        except Exception as e:                          # noqa: BLE001
            print(f"[directory] refresh failed: {type(e).__name__}: {e}", flush=True)
        await asyncio.sleep(EVERY)


@app.on_event("startup")
async def _start() -> None:
    global _task
    _task = asyncio.create_task(_keep_looking())


@app.on_event("shutdown")
async def _stop() -> None:
    if _task is not None:
        _task.cancel()


def _forward(request: Request) -> Optional[Response]:
    """
    A name this directory gave a gateway leads to that gateway. 307, so that the method and
    the body go along and nothing remembers it after the name is gone.
    """
    host = request.headers.get("host", "").split(":")[0].lower().rstrip(".")
    if not BOOK.base or not host.endswith("." + BOOK.base):
        return None
    label = host[:-len(BOOK.base) - 1]
    path = request.scope.get("raw_path", b"/").decode("latin-1").split("?")[0]
    query = request.scope.get("query_string", b"").decode("latin-1")
    # Always one slash first, so that the path cannot become part of the address.
    path = "/" + path.lstrip("/") + (f"?{query}" if query else "")
    if label == "www":
        return Response(None, 308, {"Location": f"https://{BOOK.base}{path}"})
    e = BOOK.named(label)
    if e is None:
        return JSONResponse({"error": "no gateway has this name"}, 404)
    if e.state != LIVE:
        return JSONResponse({"error": "this gateway is not passing its checks"}, 503)
    return Response(None, 307, {"Location": f"https://{e.domain}{path}", "Cache-Control": "no-store",
                                "Access-Control-Allow-Origin": "*"})


@app.middleware("http")
async def _headers(request: Request, call_next) -> Response:
    r = _forward(request) or await call_next(request)
    for k, v in SAFE.items():
        r.headers[k] = v
    return r


def _public(e: Entry) -> dict:
    return {**e.public(BOOK.base), "tiers": G.tiers_of(e)}


def _url(request: Request) -> str:
    return URL or str(request.base_url).rstrip("/")


def _listing() -> dict:
    nodes = [_public(e) for e in BOOK.listed()]
    return {"directory": NAME, "generatedAt": int(time.time()), "checkedEvery": EVERY,
            "note": "listed, not endorsed: verify a gateway yourself before you trust it",
            "counts": {"listed": len(nodes),
                       "live": sum(n["status"] == "live" for n in nodes)},
            "nodes": nodes}


def _checked() -> Optional[dict]:
    """What the synthetic checks found, or None where this directory runs none."""
    if CHECKS is None:
        return None
    return CHECKS.document(H.offered_by(e.seen.upstreams for e in BOOK.listed()
                                        if e.state == LIVE and e.seen))


async def _join(request: Request, text: object) -> tuple[int, dict]:
    if _too_often(request):
        return 429, {"error": "too many requests to join; try again in a minute"}
    try:
        entry, new = await BOOK.join(hostname(text if isinstance(text, str) else ""))
    except ValueError as e:
        return 400, {"error": str(e)}
    except Refused as e:
        return e.status, {"error": str(e)}
    return (201 if new else 200), {"listed": True, "new": new, "node": _public(entry)}


#: Any web page may read these: they are the same for everyone.
OPEN = {"Access-Control-Allow-Origin": "*", "Cache-Control": "public, max-age=30"}


def _markdown(request: Request) -> Response:
    return Response(G.markdown(NAME, BOOK, EVERY, _url(request), PRIVACY, _checked()),
                    media_type="text/markdown; charset=utf-8", headers={**OPEN, "Vary": "Accept"})


@app.get("/")
async def page(request: Request) -> Response:
    """The page, or the same as Markdown or JSON for whoever asks for that and not for HTML."""
    accept, url = request.headers.get("accept", ""), _url(request)
    if "text/html" not in accept:
        if "text/markdown" in accept:
            return _markdown(request)
        if "application/json" in accept:
            return JSONResponse(_listing(), headers={**OPEN, "Vary": "Accept"})
    return HTMLResponse(render(NAME, BOOK.listed(), EVERY, url=url, base=BOOK.base, privacy=PRIVACY,
                               checks=_checked()), headers={
        "Vary": "Accept", "Link": ", ".join((
            f'<{url}/.well-known/api-catalog>; rel="api-catalog"',
            f'<{url}/openapi.json>; rel="service-desc"; type="application/vnd.oai.openapi+json"',
            f'<{url}/index.md>; rel="alternate"; type="text/markdown"',
            f'<{url}/llms.txt>; rel="describedby"; type="text/plain"'))})


@app.post("/")
async def page_join(request: Request) -> HTMLResponse:
    text = (parse_qs((await request.body()).decode("utf-8", "replace")).get("domain") or [""])[0]
    status, said = await _join(request, text)
    words = said.get("error") or (f"{said['node']['domain']} "
                                  + ("is now listed." if said["new"] else "was already listed."))
    if said.get("new") and said["node"].get("address"):
        words += f" It can also be reached at {said['node']['address']}. {NAME_SOON}"
    return HTMLResponse(render(NAME, BOOK.listed(), EVERY, words, status < 300,
                               url=_url(request), base=BOOK.base, privacy=PRIVACY,
                               checks=_checked()), status)


@app.get("/index.md")
async def as_markdown(request: Request) -> Response:
    return _markdown(request)


@app.get("/llms.txt")
async def llms(request: Request) -> Response:
    return Response(G.llms(NAME, BOOK, _url(request), PRIVACY), media_type="text/plain; charset=utf-8",
                    headers=OPEN)


@app.get("/robots.txt")
async def robots() -> Response:
    return Response("User-agent: *\nAllow: /\n", media_type="text/plain")


@app.api_route("/favicon.ico", methods=["GET", "HEAD"])
@app.api_route("/icon.png", methods=["GET", "HEAD"])
async def icon(request: Request) -> Response:
    data, kind = ICONS[request.url.path.lstrip("/")]
    return Response(data, media_type=kind, headers={"Cache-Control": "public, max-age=86400"})


def _described(kind: str, doc: dict) -> Response:
    return Response(json.dumps(doc, ensure_ascii=False), media_type=kind, headers=OPEN)


@app.get("/openapi.json")
async def openapi(request: Request) -> Response:
    return _described("application/vnd.oai.openapi+json", G.openapi(NAME, _url(request)))


@app.get("/.well-known/api-catalog")
async def api_catalog(request: Request) -> Response:
    return _described('application/linkset+json; profile="https://www.rfc-editor.org/info/rfc9727"',
                      G.api_catalog(_url(request)))


@app.get("/.well-known/ai-catalog.json")
@app.get("/.well-known/ard.json")
async def ai_catalog(request: Request) -> Response:
    return _described("application/ai-catalog+json", G.ai_catalog(NAME, _url(request)))


@app.get(KEYS_AT)
async def agents_keys() -> Response:
    """Where a gateway reads the key that this directory's own agents sign with."""
    if CHECKS is None:
        return JSONResponse({"error": "this directory has no agents"}, 404)
    return Response(CHECKS.keys, media_type="application/http-message-signatures-directory+json",
                    headers={"Cache-Control": "public, max-age=300"})


@app.get("/.well-known/{name}")
async def proof(name: str) -> Response:
    """Last of these, so that it can take no other's place."""
    if name not in PROOFS:
        return JSONResponse({"error": "nothing here"}, 404)
    return Response(PROOFS[name], media_type="text/plain", headers={"Cache-Control": "no-store"})


@app.get("/mcp/server-card")
async def server_card(request: Request) -> Response:
    return _described("application/mcp-server-card+json", G.card(NAME, _url(request)))


#: The MCP endpoint knows no caller and keeps no secret, so any page may use it too.
ANY_PAGE = {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, Accept, MCP-Protocol-Version, Mcp-Method, "
                                            "Mcp-Name, Mcp-Session-Id, Last-Event-ID",
            "Access-Control-Max-Age": "86400"}


@app.options("/mcp")
async def mcp_preflight() -> Response:
    return Response(None, 204, ANY_PAGE)


@app.post("/mcp")
async def mcp(request: Request) -> Response:
    r = await _mcp(request)
    r.headers.update(ANY_PAGE)
    return r


async def _mcp(request: Request) -> Response:
    url = _url(request)
    info = {"name": G.server_name(url), "title": NAME, "version": G.VERSION}
    try:
        body = json.loads(await request.body())
    except (ValueError, RecursionError):
        body = None
    try:
        msg = M.read(request.headers.items(), body if isinstance(body, dict) else {})
        if msg.id is None:
            return Response(None, 202)
        if msg.method in ("initialize", "server/discover", "ping"):
            return M.hello(msg, info)
        if msg.method == "tools/list":
            return M.result(msg, {"tools": G.TOOLS}, info)
        if msg.method != "tools/call":
            raise M.Refused(-32601, f"method not found: {msg.method}", 404, msg.id)
    except M.Refused as e:
        return M.failure(e)
    text, more, wrong = await G.call(BOOK, url, msg.params.get("name"), msg.params.get("arguments"),
                                     _public, lambda d: _join(request, d))
    return M.result(msg, {"content": [{"type": "text", "text": text}], "isError": wrong,
                          **({"structuredContent": more} if more else {})}, info)


@app.get("/v1/nodes")
async def nodes() -> JSONResponse:
    return JSONResponse(_listing(), headers=OPEN)


@app.post("/v1/nodes")
async def join(request: Request) -> JSONResponse:
    try:
        body = json.loads(await request.body())
    except (ValueError, RecursionError):
        body = None
    if not isinstance(body, dict):
        return JSONResponse({"error": 'send {"domain": "gateway.example.org"}'}, 400)
    status, said = await _join(request, body.get("domain"))
    return JSONResponse(said, status)


@app.get("/v1/checks")
async def checks() -> JSONResponse:
    found = _checked()
    if found is None:
        return JSONResponse({"error": "this directory makes no synthetic checks"}, 404)
    return JSONResponse(found, headers=OPEN)


@app.post("/v1/checks")
async def report(request: Request) -> JSONResponse:
    if CHECKS is None:
        return JSONResponse({"error": "this directory makes no synthetic checks"}, 404)
    status, said = await CHECKS.report(request.headers, await request.body(), BOOK.entries)
    return JSONResponse(said, status)


@app.get("/health")
async def health() -> dict:
    return {"ok": True, "role": "directory", "listed": len(BOOK.entries),
            "checkedEvery": EVERY}
