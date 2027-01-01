"""
directory.app — the public list of gateways, as a page and as JSON.

    GET  /             the page
    GET  /v1/nodes     the same as JSON, readable from any web page
    POST /v1/nodes     {"domain": "gateway.example.org"}: check it now and list it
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
import time
from collections import OrderedDict, deque
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from federation.peering import hostname
from protocol.http_limits import BodyLimit
from protocol.http_timeouts import address_of

from .book import Book, Refused
from .check import by_domain
from .page import render

NAME = os.getenv("XCP_DIRECTORY_NAME", "XCP gateway directory")
EVERY = int(os.getenv("XCP_DIRECTORY_INTERVAL", "120"))
if EVERY < 10:
    raise RuntimeError("XCP_DIRECTORY_INTERVAL must be at least 10 seconds")
FOUNDING = [hostname(d) for d in os.getenv("XCP_DIRECTORY_NODES", "").split(",") if d.strip()]
BOOK = Book(by_domain, FOUNDING, os.getenv("XCP_DIRECTORY_FILE", ""))

#: Each join makes this service visit an address a stranger chose.
EACH, ALL, WINDOW = 5, 60, 60.0

SAFE = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; "
                                   "form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
        "Strict-Transport-Security": "max-age=31536000"}

app = FastAPI(title="XCP Directory", version="0.4.0", docs_url=None, redoc_url=None,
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


@app.middleware("http")
async def _headers(request: Request, call_next) -> Response:
    r = await call_next(request)
    for k, v in SAFE.items():
        r.headers[k] = v
    return r


def _listing() -> dict:
    nodes = [e.public() for e in BOOK.listed()]
    return {"directory": NAME, "generatedAt": int(time.time()), "checkedEvery": EVERY,
            "note": "listed, not endorsed: verify a gateway yourself before you trust it",
            "counts": {"listed": len(nodes),
                       "live": sum(n["status"] == "live" for n in nodes)},
            "nodes": nodes}


async def _join(request: Request, text: object) -> tuple[int, dict]:
    if _too_often(request):
        return 429, {"error": "too many requests to join; try again in a minute"}
    try:
        entry, new = await BOOK.join(hostname(text if isinstance(text, str) else ""))
    except ValueError as e:
        return 400, {"error": str(e)}
    except Refused as e:
        return e.status, {"error": str(e)}
    return (201 if new else 200), {"listed": True, "new": new, "node": entry.public()}


@app.get("/")
async def page() -> HTMLResponse:
    return HTMLResponse(render(NAME, BOOK.listed(), EVERY))


@app.post("/")
async def page_join(request: Request) -> HTMLResponse:
    text = (parse_qs((await request.body()).decode("utf-8", "replace")).get("domain") or [""])[0]
    status, said = await _join(request, text)
    words = said.get("error") or (f"{said['node']['domain']} "
                                  + ("is now listed." if said["new"] else "was already listed."))
    return HTMLResponse(render(NAME, BOOK.listed(), EVERY, words, status < 300), status)


@app.get("/v1/nodes")
async def nodes() -> JSONResponse:
    return JSONResponse(_listing(), headers={"Access-Control-Allow-Origin": "*",
                                             "Cache-Control": "public, max-age=30"})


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


@app.get("/health")
async def health() -> dict:
    return {"ok": True, "role": "directory", "listed": len(BOOK.entries),
            "checkedEvery": EVERY}
