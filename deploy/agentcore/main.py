"""
One monitoring agent on Amazon Bedrock AgentCore Runtime. Each start of it makes one check:

    get a certificate from a gateway, as the directory's own agent, and keep it for the day
    ask that gateway for one vendor's tools, and call one that only reads. Without a key,
    make the same call and see that the vendor itself answers by asking for one
    tell the directory whether it worked and how long the call took

It uses no language model, writes nothing at a vendor, and never logs an answer or a key.

    AGENT       which integration (probes.py), or `gateways`
    DIRECTORY   https:// address of the directory to report to, and the name it enters under
    GATEWAYS    comma-separated domains, taken in turn
    EVERY       seconds between checks, as scheduled
    PARAMETERS  where its parameters are, such as /xcp/agents
    TOKEN_ROLE  for `aws` only: the role it signs in to AWS's own server with

Status: XCP is a draft proposal.
"""
from __future__ import annotations

import base64
import json
import os
import socket
import ssl
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional

from probes import GATEWAYS, OWN_ROLE, PROBES, SCHEME, scopes
from vouch import sign_request

MOST = 1024 * 1024
TIMEOUT = 30


class Found(Exception):
    """How a check ended, if not well: one of directory/monitor.py's reasons, or `no_key`."""


class Asked(Found):
    """The vendor answered, and wants a key it takes."""

    def __init__(self, took: int) -> None:
        super().__init__("no_key")
        self.took = took


# ── the parameters, and nothing else, come from AWS ──

def _aws(service: str, **kw: Any) -> Any:
    import boto3
    from botocore.config import Config
    return boto3.client(service, config=Config(connect_timeout=5, read_timeout=10,
                                               retries={"max_attempts": 2}), **kw)


class Store:
    """This agent's parameters, under PARAMETERS. All of them are encrypted."""

    def __init__(self, root: str, client: Any = None) -> None:
        self._root, self._ssm = root.rstrip("/"), client or _aws("ssm")

    def get(self, name: str) -> Optional[str]:
        try:
            return self._ssm.get_parameter(Name=f"{self._root}/{name}", WithDecryption=True)[
                "Parameter"]["Value"].strip()
        except self._ssm.exceptions.ParameterNotFound:
            return None

    def put(self, name: str, value: str) -> None:
        self._ssm.put_parameter(Name=f"{self._root}/{name}", Value=value, Type="SecureString",
                                Overwrite=True)


# ── asking ──

class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a: Any) -> None:
        return None                 # a signature or a key is for the host it was made for


def ask(url: str, data: bytes, headers: dict[str, str],
        tls: Optional[ssl.SSLContext] = None) -> tuple[int, str]:
    req = urllib.request.Request(url, data, {
        "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
        "User-Agent": "xcp-monitor (synthetic check)", **headers})
    opener = urllib.request.build_opener(
        _Stay, urllib.request.HTTPSHandler(context=tls or ssl.create_default_context()))
    try:
        with opener.open(req, timeout=TIMEOUT) as r:
            return r.status, r.read(MOST).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(MOST).decode("utf-8", "replace")
    except (socket.timeout, TimeoutError):
        raise Found("timeout") from None
    except urllib.error.URLError as e:
        raise Found("timeout" if isinstance(e.reason, (socket.timeout, TimeoutError))
                    else "gateway") from None
    except (OSError, ValueError):
        raise Found("gateway") from None


def _answer(text: str) -> dict[str, Any]:
    """The JSON-RPC answer in a body, which may be JSON or an event stream."""
    for part in [text, *(x[5:] for x in text.splitlines() if x.startswith("data:"))]:
        try:
            d = json.loads(part)
        except ValueError:
            continue
        if isinstance(d, dict) and ("result" in d or "error" in d):
            return d
    return {}


# ── standing at a gateway ──

def purpose(name: str) -> dict[str, Any]:
    return {
        "statement": f"Check that {name} can be reached through the public gateways, and how fast.",
        "beneficiaries": ["everyone who uses the public gateways"],
        "scopes": scopes(name), "metrics": [],
        "background": {
            "organisation": "AGI Gateway", "jurisdiction": "IE",
            "accountable": "Maintainers of AGI-Gateway/XCP",
            "humanFallback": "A maintainer makes the same call by hand.",
            "laws": [{"cite": "GDPR Art. 5(1)(c)", "forbids": [],
                      "why": "The check uses a test account and keeps nothing of the answer."}]},
        "reviewAfterCalls": 1000}


def enrol(gateway: str, name: str, directory: str, signing_key: str) -> dict[str, Any]:
    """A certificate for a day, as an agent of the directory's domain."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as s
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(key, hashes.SHA256())
    body = json.dumps({"csr": csr.public_bytes(s.Encoding.PEM).decode(),
                       "purpose": purpose(name)}).encode()
    status, text = ask(f"https://{gateway}/v1/enrol", body, _signed(signing_key, directory,
                                                                     gateway, "/v1/enrol", body))
    got = json.loads(text) if status == 200 else {}
    if got.get("tier") != "hearth":
        print(f"{gateway} gave no certificate ({status})", flush=True)
        raise Found("gateway")
    return {"certificate": got["certificate"], "until": got["notAfter"], "scopes": scopes(name),
            "key": key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()).decode()}


def _signed(signing_key: str, directory: str, authority: str, path: str, body: bytes) -> dict[str, str]:
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    return sign_request(load_pem_private_key(signing_key.encode(), None), directory,
                        method="POST", authority=authority, path=path, body=body)


def _tls(mine: dict[str, Any]) -> ssl.SSLContext:
    tls = ssl.create_default_context()
    with tempfile.TemporaryDirectory() as d:
        for f in ("certificate", "key"):
            with os.fdopen(os.open(f"{d}/{f}", os.O_WRONLY | os.O_CREAT, 0o600), "w") as out:
                out.write(mine[f])
        tls.load_cert_chain(f"{d}/certificate", f"{d}/key")
    return tls


def standing(store: Any, name: str, gateway: str, directory: str, now: float) -> ssl.SSLContext:
    """
    The day's certificate for this gateway, or a new one. Kept between checks, because a
    gateway holds a limited number of certificates and purposes for everyone who uses it.
    """
    kept = store.get(f"{name}/{gateway}")
    mine = json.loads(kept) if kept else {}
    # Its purpose names the tools it may call, so other tools need another one.
    if mine.get("until", 0) < now + 1800 or mine.get("scopes") != scopes(name):
        mine = enrol(gateway, name, directory, store.get("signing-key") or "")
        store.put(f"{name}/{gateway}", json.dumps(mine))
    return _tls(mine)


# ── signing in to the vendor ──

def credential(store: Any, name: str) -> str:
    if name == OWN_ROLE:
        role = _aws("sts").assume_role(RoleArn=os.environ["TOKEN_ROLE"],
                                       RoleSessionName="xcp-monitor")["Credentials"]
        return "Bearer " + _aws(
            "signin", region_name="us-east-1", aws_access_key_id=role["AccessKeyId"],
            aws_secret_access_key=role["SecretAccessKey"], aws_session_token=role["SessionToken"],
        ).create_oauth2_token_with_iam(
            grantType="client_credentials", resource="aws-mcp.amazonaws.com")["accessToken"]
    kept = store.get(name)
    if not kept:
        raise Found("no_key")
    if not kept.startswith("{"):
        known = kept.partition(" ")[0].lower() in ("bearer", "basic", "sentry-bearer")
        return kept if known else f"{SCHEME.get(name, 'Bearer')} {kept}"
    return "Bearer " + _refresh(store, name, json.loads(kept))


def _refresh(store: Any, name: str, d: dict[str, Any]) -> str:
    """An OAuth access token. Many vendors give a new refresh token each time: keep it."""
    if d.get("access_token") and d.get("until", 0) > time.time() + 300:
        return d["access_token"]
    url = d["token_url"]
    if not url.startswith("https://"):
        raise Found("no_key")
    form = {"grant_type": "refresh_token", "refresh_token": d["refresh_token"],
            "client_id": d["client_id"]}
    headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
    if d.get("client_secret") and d.get("client_auth") == "basic":
        pair = ":".join(urllib.parse.quote(d[k], safe="") for k in ("client_id", "client_secret"))
        headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
    elif d.get("client_secret"):
        form["client_secret"] = d["client_secret"]
    try:
        status, text = ask(url, urllib.parse.urlencode(form).encode(), headers)
        got = json.loads(text)
    except (Found, ValueError):
        raise Found("no_key") from None
    if status != 200 or not isinstance(got, dict) or not got.get("access_token"):
        raise Found("no_key")
    store.put(name, json.dumps({**d, "access_token": got["access_token"],
                                "refresh_token": got.get("refresh_token") or d["refresh_token"],
                                "until": int(time.time()) + int(got.get("expires_in") or 600)}))
    return got["access_token"]


# ── the check ──

def rpc(gateway: str, at: str, tls: ssl.SSLContext, method: str, params: dict[str, Any],
        extra: dict[str, str]) -> tuple[dict[str, Any], int]:
    """(result, milliseconds), or why not."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    t0 = time.perf_counter()
    status, text = ask(f"https://{gateway}{at}", body, extra, tls)
    took = round((time.perf_counter() - t0) * 1000)
    d = _answer(text)
    result = d.get("result")
    if isinstance(result, dict) and not result.get("isError"):
        return result, took
    said = json.dumps(result or d.get("error") or text).lower()
    if "did not accept the key" in said or "needs a key of your own" in said:
        raise Asked(took)
    if status == 429 or "rate limit" in said or "too many requests" in said:
        raise Found("rate_limited")
    # Never what was said: an answer may name an account.
    print(f"{method} at {gateway}{at}: {status}, "
          f"{'the tool reported an error' if isinstance(result, dict) else 'refused'}", flush=True)
    raise Found("vendor" if isinstance(result, dict) or status in (502, 504) else "gateway")


def choose(name: str, tools: list[Any]) -> Optional[tuple[str, dict[str, Any]]]:
    listed = {t["name"]: t for t in tools if isinstance(t, dict) and isinstance(t.get("name"), str)}
    for tool, args in PROBES[name]:
        t = listed.get(tool)
        if t is None:
            continue
        hints = t.get("annotations") or {}
        if hints.get("readOnlyHint") is False or hints.get("destructiveHint") is True:
            continue
        need = (t.get("inputSchema") or {}).get("required") or []
        if set(need) <= set(args):
            return tool, args
    return None


def knock(name: str, gateway: str, tls: ssl.SSLContext) -> int:
    """
    The same call without a key, to hear the vendor ask for one. Only the vendor's own
    answer counts: a refusal by the gateway says nothing about what is behind it.
    """
    tool, args = PROBES[name][0]
    try:
        return rpc(gateway, f"/mcp/{name}", tls, "tools/call", {"name": tool, "arguments": args},
                   {})[1]
    except Asked as e:
        return e.took


def check(store: Any, name: str, gateway: str, directory: str, now: float) -> tuple[str, int, int]:
    """("" or "reached", milliseconds, how many tools the vendor offered or 0). Raises Found."""
    tls = standing(store, name, gateway, directory, now)
    if name == GATEWAYS:
        return "", rpc(gateway, "/mcp", tls, "tools/list", {}, {})[1], 0
    try:
        extra = {"XCP-Upstream-Credential": credential(store, name), "XCP-Upstream-Audience": name}
        try:
            tools, took = rpc(gateway, f"/mcp/{name}", tls, "tools/list", {}, extra)
        except Found as e:
            if str(e) != "vendor":
                raise
            # Either the vendor is down or it turns this key away in words of its own. If it
            # still asks for a key, it is up, and what is wrong may only be ours.
            took = knock(name, gateway, tls)
            print(f"{name} answers, but not with the key it was given", flush=True)
            return "reached", took, 0
        call = choose(name, tools.get("tools") or [])
        if call is None:
            print(f"{name} lists none of the tools this agent may call", flush=True)
            return "reached", took, 0
        return "", rpc(gateway, f"/mcp/{name}", tls, "tools/call",
                       {"name": call[0], "arguments": call[1]}, extra)[1], len(tools["tools"])
    except Found as e:
        if str(e) != "no_key":
            raise
    return "reached", knock(name, gateway, tls), 0


def turn(name: str, gateways: list[str], every: int, now: float) -> str:
    """One gateway at a time, and not the same one for every agent."""
    return gateways[(int(now) // every + sum(name.encode())) % len(gateways)]


def run(store: Any, env: Any = os.environ) -> dict[str, Any]:
    name, directory, every = env["AGENT"], env["DIRECTORY"], int(env["EVERY"])
    now = time.time()
    gateway = turn(name, [g for g in env["GATEWAYS"].split(",") if g], every, now)
    why, ms, tools = "", None, 0
    try:
        why, ms, tools = check(store, name, gateway, directory, now)
    except Found as e:
        why = str(e)
    body = json.dumps({"integration": name, "gateway": gateway, "at": int(now), "why": why,
                       "ms": ms, "every": every, **({"tools": tools} if tools else {})}).encode()
    host = urllib.parse.urlsplit(directory).netloc
    status, _ = ask(f"{directory}/v1/checks", body,
                    _signed(store.get("signing-key") or "", directory, host, "/v1/checks", body))
    out = {"integration": name, "gateway": gateway, "why": why, "ms": ms, "reported": status == 200}
    print(json.dumps(out), flush=True)
    return out


# ── what AgentCore calls ──

class Handler(BaseHTTPRequestHandler):
    def _say(self, status: int, d: dict[str, Any]) -> None:
        body = json.dumps(d).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        self._say(200, {"status": "Healthy"}) if self.path == "/ping" else self._say(404, {})

    def do_POST(self) -> None:
        self.rfile.read(min(int(self.headers.get("Content-Length") or 0), MOST))
        if self.path != "/invocations":
            return self._say(404, {})
        try:
            self._say(200, run(Store(os.environ["PARAMETERS"])))
        except Exception as e:                          # noqa: BLE001
            # The kind only: a message could hold what was sent.
            print(f"the check could not be made: {type(e).__name__}", flush=True)
            self._say(500, {"error": type(e).__name__})

    def log_message(self, *a: Any) -> None:
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
