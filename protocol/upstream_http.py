"""
protocol.upstream_http — the gateway's connection to tool servers.

The same calls httpx takes, for less: httpx is written in Python and spends about
0.55 ms of processor time on one POST, more than all of XCP's checks together. This
puts aiohttp behind the one method the gateway uses, with httpx's own exceptions,
because "did this call leave?" is decided by which one is raised.

Without aiohttp installed, httpx does the work as before. XCP_UPSTREAM_CLIENT=httpx
asks for it.
"""
from __future__ import annotations

import asyncio
import json as _json
import os
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import Any, Optional

import httpx

MAX_ANSWER = 64 * 1024 * 1024
CONNECT, READ = 5.0, 30.0


class Answer:
    __slots__ = ("status_code", "content", "headers")

    def __init__(self, status_code: int, content: bytes, headers: Any) -> None:
        self.status_code, self.content, self.headers = status_code, content, headers


class AioClient:
    def __init__(self) -> None:
        import aiohttp
        self._a = aiohttp
        self._s: Optional[Any] = None

    def _session(self):
        if self._s is None or self._s.closed:
            a = self._a
            self._s = a.ClientSession(
                connector=a.TCPConnector(
                    limit=200, keepalive_timeout=30,
                    ssl=httpx.create_ssl_context()),        # the same roots as before
                timeout=a.ClientTimeout(total=None, connect=READ,
                                        sock_connect=CONNECT, sock_read=READ),
                # One client serves every agent, so it must not remember for one what
                # a server said to another.
                cookie_jar=a.DummyCookieJar(), trust_env=True)
        return self._s

    async def post(self, url: str, json: Any = None,            # noqa: A002
                   headers: Optional[dict[str, str]] = None) -> Answer:
        a = self._a
        body = _json.dumps(json, ensure_ascii=False, separators=(",", ":"),
                           allow_nan=False).encode("utf-8")
        try:
            async with self._session().post(
                    url, data=body, allow_redirects=False,
                    headers={"Content-Type": "application/json", **(headers or {})}) as r:
                parts, size = [], 0
                async for chunk in r.content.iter_any():
                    size += len(chunk)
                    if size > MAX_ANSWER:
                        raise httpx.DecodingError("the answer is too large")
                    parts.append(chunk)
                return Answer(r.status, b"".join(parts), r.headers)
        # The order matters: a failure to connect is the only proof it never left.
        except a.ConnectionTimeoutError as e:
            raise httpx.ConnectTimeout(str(e) or "connecting took too long") from e
        except a.ClientConnectorError as e:
            raise httpx.ConnectError(str(e)) from e
        except a.InvalidURL as e:
            raise httpx.UnsupportedProtocol(f"bad address {e}") from e
        except asyncio.TimeoutError as e:
            raise httpx.ReadTimeout("no answer in time") from e
        except a.ClientError as e:
            raise httpx.ReadError(f"{type(e).__name__}: {e}") from e

    async def aclose(self) -> None:
        if self._s is not None:
            await self._s.close()


def client():
    if os.getenv("XCP_UPSTREAM_CLIENT", "auto") != "httpx":
        try:
            return AioClient()
        except ImportError:
            pass
    return httpx.AsyncClient(
        # As above: keeps no cookies, because the next call is another agent's.
        cookies=CookieJar(DefaultCookiePolicy(allowed_domains=[])),
        timeout=httpx.Timeout(READ, connect=CONNECT),
        limits=httpx.Limits(max_connections=200, max_keepalive_connections=50,
                            keepalive_expiry=30.0))
