"""
directory.agents — the same directory for programs: Markdown, discovery files and MCP.

    /llms.txt                       what this is and where everything is
    /openapi.json                   the API
    /.well-known/api-catalog        RFC 9727: where the API is described
    /.well-known/ai-catalog.json    Agentic Resource Discovery: the same for agents
    /mcp                            an MCP server, open to anyone, with four tools
    /mcp/server-card                what an MCP client needs to connect (SEP-2127)

The MCP server reads the list and can add a gateway to it, under the same checks and the
same allowance as the form. It holds no secrets and acts for nobody.

Status: XCP is a draft proposal.
"""
from __future__ import annotations

import re
import time
from typing import Any, Awaitable, Callable, Mapping, Optional
from urllib.parse import urlsplit

from protocol.mcp_client import LEGACY, MODERN

from . import guide as G
from . import monitor as H
from .book import LIVE, Book, Entry

VERSION = "0.7.3"


def _md(v: object) -> str:
    """A stranger's text, as text: nothing in it is a link, a table or a heading."""
    return re.sub(r"([\\`*_\[\]<>|#!])", r"\\\1", str(v))


def tiers_of(e: Entry) -> list[str]:
    if not e.seen or not e.seen.purposes:
        return []
    return ["hell", "hearth"] + (["heaven"] if e.seen.heaven else [])


def _example(book: Book) -> str:
    return next((e.domain for e in book.listed() if e.state == LIVE), "GATEWAY")


def _code(text: str) -> str:
    return f"```bash\n{text}\n```\n"


def _bullets(lines) -> str:
    return "".join(f"- {x}\n" for x in lines)


def join_text(gateway: str) -> str:
    return (f"{_code(G.join_commands(gateway))}\n"
            + _bullets(n.replace("GATEWAY", gateway) for n in G.JOIN_NOTES)
            + "\nWhat each tier asks for:\n\n"
            + _bullets(f"**{n}**: {what}" for n, _, what in G.TIERS)
            + f"\nTo enter Hearth, see {G.DOCS}open-door.md\n")


def run_text(url: str, how: str = "") -> str:
    out = f"Get a certificate for its name:\n\n{_code(G.CERT)}"
    for name, (needs, commands) in G.run_commands(url).items():
        if how in ("", name):
            out += f"\n### With {'PyPI' if name == 'pypi' else name}\n\n{needs}\n\n{_code(commands)}"
    return (out + "\n" + _bullets(G.RUN_NOTES)
            + f"\nOn AWS: {G.SOURCE}/blob/main/deploy/aws/README.md\n")


def _checks(found: Optional[Mapping[str, Any]], url: str) -> str:
    if not found:
        return ""

    def row(name: str, d: Mapping[str, Any]) -> str:
        at = (time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(d["checked"])) if d.get("checked")
              else "never")
        return "| " + " | ".join((_md(name), H.shown(d["state"]), f"{d['tools']:,}" if "tools" in d else "–",
                                 *H.figures(d), at)) + " |"
    rows = [row("The gateways themselves", found["gateways"]),
            *(row(d["name"], d) for d in found["integrations"])]
    return f"""
## Integrations

{H.MEANING}

{H.counts(found["integrations"])}

| Integration | State | Tools | Available, 24 hours | 7 days | Typical time | Last check |
|---|---|---|---|---|---|---|
{chr(10).join(rows)}

As JSON: {url}/v1/checks
"""


def markdown(name: str, book: Book, every: int, url: str, privacy: str = "",
             checks: Optional[Mapping[str, Any]] = None) -> str:
    entries, now = book.listed(), int(time.time())
    rows = []
    for e in entries:
        s = e.seen
        rows.append("| " + " | ".join((
            f"https://{e.domain}", e.state, ", ".join(tiers_of(e)) or "not stated",
            _md(s.site) if s and s.site else "not stated",
            _md(", ".join(s.upstreams)) if s and s.upstreams else "none",
            f"https://{e.name}.{book.base}" if book.base and e.name else "")) + " |")
    live = sum(e.state == LIVE for e in entries)
    return f"""# {_md(name)}

{live} of {len(entries)} gateways are live. Each is checked from here every {every} seconds.
{G.MEANING}

| Gateway | State | Tiers | Location | Integrations | Also at |
|---|---|---|---|---|---|
{chr(10).join(rows)}

As of {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(now))}.
{_checks(checks, url)}
## Use a gateway

{join_text(_example(book))}
## Run a gateway

{run_text(url)}
## For programs

{links(url)}{_notice(privacy)}"""


def _notice(privacy: str) -> str:
    return f"\nPrivacy notice, with what is kept about callers: {privacy}\n" if privacy else ""


def links(url: str) -> str:
    return _bullets((
        f"List as JSON: {url}/v1/nodes",
        f"Add a gateway: POST {url}/v1/nodes with {{\"domain\": \"gw.example.org\"}}",
        f"MCP server, no sign-in: {url}/mcp",
        f"API description: {url}/openapi.json",
        f"This page as Markdown: {url}/index.md",
        f"Source: {G.SOURCE}"))


def _live(book: Book, most: int = 20) -> str:
    live = [e for e in book.listed() if e.state == LIVE]
    more = [f"{len(live) - most} more are in the list below"] if len(live) > most else []
    return _bullets([f"https://{e.domain} (tiers: {', '.join(tiers_of(e)) or 'not stated'})"
                     for e in live[:most]] + more) or "None at the moment.\n"


def llms(name: str, book: Book, url: str, privacy: str = "") -> str:
    return f"""# {_md(name)}

> A public list of XCP gateways. An XCP gateway stands between AI agents and tools, and decides
> call by call what an agent may do. Anyone may use these gateways, and anyone may add one.

To start: get a certificate from a gateway that is live, then use its MCP endpoint.

{_code(G.join_commands(_example(book)))}
## Live gateways

{_live(book)}
## Pages

- [The list, and how to use and run a gateway]({url}/index.md)
- [The list as JSON]({url}/v1/nodes)
- [API description (OpenAPI)]({url}/openapi.json)

## MCP

- {url}/mcp, streamable HTTP, no sign-in. Tools: {', '.join(t['name'] for t in TOOLS)}

## Documentation

- [The open door: joining, and how to enter Hearth]({G.DOCS}open-door.md)
- [The three tiers]({G.DOCS}purpose.md)
- [Documentation]({G.SITE})
- [Source]({G.SOURCE})
{_notice(privacy)}"""


# ── discovery files ──

def server_name(url: str) -> str:
    return ".".join(reversed((urlsplit(url).hostname or "localhost").split("."))) + "/directory"


def card(name: str, url: str) -> dict[str, Any]:
    return {"$schema": "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json",
            "name": server_name(url), "version": VERSION, "title": name[:100],
            "description": "Find XCP gateways that agents may use, and learn how to use or run one.",
            "websiteUrl": url + "/", "repository": {"url": G.SOURCE, "source": "github"},
            "remotes": [{"type": "streamable-http", "url": url + "/mcp",
                         "supportedProtocolVersions": [MODERN, *LEGACY]}]}


def ai_catalog(name: str, url: str) -> dict[str, Any]:
    host = urlsplit(url).hostname
    return {"specVersion": "1.0", "entries": [
        {"identifier": f"urn:air:{host}:directory:mcp", "displayName": name,
         "type": "application/mcp-server-card+json", "url": url + "/mcp/server-card",
         "description": "Find public XCP gateways, and learn how to use or run one.",
         "representativeQueries": ["which public gateways can my agent use",
                                   "how do I get a certificate for an XCP gateway",
                                   "how do I run my own XCP gateway",
                                   "find a gateway that offers GitHub tools"]},
        {"identifier": f"urn:air:{host}:directory:api", "displayName": f"{name} API",
         "type": "application/vnd.oai.openapi+json", "url": url + "/openapi.json",
         "description": "The list of gateways as JSON, and a way to add one.",
         "representativeQueries": ["list XCP gateways as JSON",
                                   "add my gateway to the directory"]}]}


def api_catalog(url: str) -> dict[str, Any]:
    return {"linkset": [{
        "anchor": url + "/v1/nodes",
        "service-desc": [{"href": url + "/openapi.json", "type": "application/vnd.oai.openapi+json"}],
        "service-doc": [{"href": url + "/index.md", "type": "text/markdown"},
                        {"href": url + "/", "type": "text/html"}],
        "status": [{"href": url + "/health", "type": "application/json"}]}]}


def openapi(name: str, url: str) -> dict[str, Any]:
    def answer(what: str, schema: dict[str, Any]) -> dict[str, Any]:
        return {"description": what, "content": {"application/json": {"schema": schema}}}

    def ref(n: str) -> dict[str, str]:
        return {"$ref": f"#/components/schemas/{n}"}
    text, num, yes = {"type": "string"}, {"type": "integer"}, {"type": "boolean"}
    joined = {"type": "object", "properties": {"listed": yes, "new": yes, "node": ref("Gateway")}}
    return {
        "openapi": "3.1.0",
        "info": {"title": name, "version": VERSION, "description": G.MEANING,
                 "license": {"name": "MIT", "identifier": "MIT"}},
        "servers": [{"url": url}],
        "paths": {
            "/v1/nodes": {
                "get": {"operationId": "listGateways", "summary": "Every listed gateway",
                        "responses": {"200": answer("The list", ref("Listing"))}},
                "post": {"operationId": "addGateway",
                         "summary": "Check a gateway now, and list it if it passes",
                         "description": "The gateway must serve a public node record at its domain. "
                                        "Five requests a minute from one address.",
                         "requestBody": {"required": True, "content": {"application/json": {
                             "schema": {"type": "object", "required": ["domain"], "properties": {
                                 "domain": {**text, "examples": ["gw.example.org"]}}}}}},
                         "responses": {
                             "200": answer("It was already listed", joined),
                             "201": answer("It is now listed", joined),
                             "400": answer("Not a public domain name", ref("Error")),
                             "409": answer("Its identity is listed under another domain", ref("Error")),
                             "422": answer("It did not pass, and why", ref("Error")),
                             "429": answer("Too many requests", ref("Error"))}}},
            "/v1/checks": {"get": {"operationId": "integrationChecks",
                                   "summary": "How each integration did in synthetic checks",
                                   "description": H.MEANING,
                                   "responses": {"200": answer("The figures", {"type": "object"}),
                                                 "404": answer("This directory makes none", ref("Error"))}}},
            "/health": {"get": {"operationId": "health", "summary": "Whether this service is up",
                                "responses": {"200": answer("It is", {"type": "object"})}}}},
        "components": {"schemas": {
            "Error": {"type": "object", "properties": {"error": text}},
            "Listing": {"type": "object", "properties": {
                "directory": text, "generatedAt": num, "checkedEvery": num, "note": text,
                "counts": {"type": "object", "properties": {"listed": num, "live": num}},
                "nodes": {"type": "array", "items": ref("Gateway")}}},
            "Gateway": {"type": "object", "properties": {
                "domain": text, "status": {"type": "string", "enum": ["live", "failing", "pending"]},
                "address": {**text, "description": "A name here that forwards to it, if it has one"},
                "tiers": {"type": "array", "items": {"type": "string",
                                                     "enum": ["hell", "hearth", "heaven"]}},
                "founding": yes, "added": num, "checked": num, "last_live": num, "problem": text,
                "listedNotEndorsed": yes,
                "seen": {"type": ["object", "null"], "description": "What the gateway says of itself",
                         "properties": {"node_id": text, "gateway_url": text, "operator": text,
                                        "site": text, "upstreams": {"type": "array", "items": text}}}}}}}}


# ── MCP ──

def _tool(name: str, title: str, what: str, props: dict[str, Any], need=(), writes=False):
    # What writes here is public at once and its caller cannot take it back, so a client
    # should ask its person first. That is what destructiveHint makes clients do.
    return {"name": name, "title": title, "description": what,
            "inputSchema": {"type": "object", "properties": props, "required": list(need),
                            "additionalProperties": False},
            "annotations": {"title": title, "readOnlyHint": not writes, "destructiveHint": writes,
                            "idempotentHint": True, "openWorldHint": writes}}


TOOLS = [
    _tool("list_gateways", "List gateways",
          "List the public XCP gateways an agent may use, with their tiers, location and "
          "integrations. What a gateway says about itself is its own word.",
          {"integration": {"type": "string", "description": "only those that offer this, such as github"},
           "tier": {"type": "string", "enum": ["hell", "hearth", "heaven"],
                    "description": "only those that have this tier"},
           "include_failing": {"type": "boolean", "description": "also those not passing their checks"}}),
    _tool("how_to_use_a_gateway", "How to use a gateway",
          "How an agent gets a certificate from a gateway, with no account, and calls tools through it.",
          {"gateway": {"type": "string", "description": "a listed gateway's domain"}}),
    _tool("how_to_run_a_gateway", "How to run a gateway",
          "The commands that start a gateway of your own and add it to this network.",
          {"package": {"type": "string", "enum": ["pypi", "npm"]}}),
    _tool("add_gateway", "Add a gateway",
          "Add a running gateway to this public list. It is checked at once. Only for a gateway "
          "whose operator wants it listed.",
          {"domain": {"type": "string", "description": "its public name, such as gw.example.org"}},
          ["domain"], writes=True),
]
_BY_NAME = {t["name"]: t for t in TOOLS}


def _arguments(tool: dict[str, Any], given: Any) -> dict[str, Any]:
    given = {} if given is None else given
    schema = tool["inputSchema"]
    if not isinstance(given, dict):
        raise ValueError("arguments must be an object")
    for k, v in given.items():
        want = schema["properties"].get(k)
        if want is None:
            raise ValueError(f"there is no argument called {k[:40]!r}")
        if not isinstance(v, bool if want["type"] == "boolean" else str):
            raise ValueError(f"{k} must be a {want['type']}")
        if "enum" in want and v not in want["enum"]:
            raise ValueError(f"{k} must be one of: {', '.join(want['enum'])}")
    for k in schema["required"]:
        if k not in given:
            raise ValueError(f"{k} is missing")
    return given


async def call(book: Book, url: str, name: Any, given: Any, public: Callable[[Entry], dict],
               join: Callable[[str], Awaitable[tuple[int, dict]]]) -> tuple[str, dict, bool]:
    """(text, structured, whether it is an error)"""
    tool = _BY_NAME.get(name) if isinstance(name, str) else None
    if tool is None:
        return f"There is no such tool. There are {', '.join(_BY_NAME)}.", {}, True
    try:
        a = _arguments(tool, given)
    except ValueError as e:
        return str(e), {}, True
    if name == "list_gateways":
        found = [e for e in book.listed()
                 if (a.get("include_failing") or e.state == LIVE)
                 and ("tier" not in a or a["tier"] in tiers_of(e))
                 and ("integration" not in a or (e.seen is not None and a["integration"].lower()
                                                 in (u.lower() for u in e.seen.upstreams)))]
        text = "\n".join(
            f"- https://{e.domain} ({e.state}). Tiers: {', '.join(tiers_of(e)) or 'not stated'}. "
            f"Location: {_md(e.seen.site or 'not stated') if e.seen else 'not stated'}. Integrations: "
            f"{_md(', '.join(e.seen.upstreams) or 'none') if e.seen else 'none'}." for e in found)
        return ((text + "\n\n" + G.MEANING) if found else "No gateway matches.",
                {"gateways": [public(e) for e in found]}, False)
    if name == "how_to_use_a_gateway":
        at = a.get("gateway", "").lower().removeprefix("https://").strip("/. ") or _example(book)
        if at not in book.entries and at != "GATEWAY":
            return "That gateway is not listed here. See list_gateways.", {}, True
        return join_text(at), {}, False
    if name == "how_to_run_a_gateway":
        return run_text(url, a.get("package", "")), {}, False
    status, said = await join(a["domain"])
    if "error" in said:
        return f"Not listed: {said['error']}", said, True
    e = said["node"]
    also = f" It can also be reached at {e['address']}." if e.get("address") else ""
    if also and said["new"]:
        also += " " + G.NAME_SOON
    return (f"{e['domain']} {'is now' if said['new'] else 'was already'} listed.{also}", said, False)
