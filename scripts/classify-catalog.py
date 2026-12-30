#!/usr/bin/env python3
"""
classify-catalog.py: put every catalog entry in a category, and say so in the docs.

    python scripts/classify-catalog.py            # classify, write snapshot and docs
    python scripts/classify-catalog.py --check    # fail if either is out of date
    python scripts/classify-catalog.py --tags     # ask publishers for keywords first

The rules are in connectors/taxonomy.py. Many entries say no more about
themselves than "MCP server for X", so --tags asks where X was published: the
keywords in the npm registry or in the repository, and the categories of the
APIs.guru directory. They are kept in the snapshot, so that a run without the
network gives the same result.
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import json
import re
import sys
import tomllib
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from connectors.loader import CATALOG_COPY, CATALOG_DIR
from connectors.taxonomy import CATEGORIES, classify, scores

SNAPSHOT = ROOT / "connectors" / "snapshot" / "servers.json"
DOCS = [ROOT / "connectors" / "README.md", ROOT / "docs" / "connectors.md"]
README = ROOT / "README.md"
DIRECTORY = ("https://raw.githubusercontent.com/APIs-guru/openapi-directory/"
             "gh-pages/v2/list.json")

#: Keywords that nearly every server carries, and so say nothing.
GENERIC = frozenset(w.strip() for w in """
mcp, mcp-server, mcpserver, mcp-servers, mcp server, modelcontextprotocol,
model-context-protocol, model_context_protocol, model context protocol, protocol,
model, context, claude, claude-code, claude code, claude-desktop, claude desktop,
claude-ai, anthropic, ai, llm, llms, cursor, agent, agents, ai-agent, ai agent,
ai-agents, ai agents, ai-tools, ai-assistant, ai assistant, copilot, chatgpt, openai,
gpt, codex, gemini, windsurf, cline, vscode, vs-code, tool, tools, server, cli, api,
rest, rest-api, sdk, typescript, javascript, nodejs, node, python, stdio, integration,
open-source, opensource, assistant, automation, developer-tools, devtools, dev-tools,
llm-tools, ai-integration, artificial-intelligence, agentic, ai-coding,
github-copilot, rust, go, golang, bun, deno, npx, npm, package, library, framework,
mcp-client, mcp-tools, mcp-tool, mcp-ui, mcp-apps, streamable-http, sse, http,
json-rpc, jsonrpc, oauth, oauth2, openapi, fastmcp, zod, ts, js, react, json,
productivity, readonly, read-only, local, local-first, self-hosted, docker, plugin,
skill, skills, kiro, zed, continue, goose, opencode, language-model, ai-native
""".replace("\n", " ").split(","))


def text_of(entry: dict) -> tuple[str, str, list[str]]:
    return (f"{entry['id']} {entry['name']}", entry.get("description", ""),
            entry.get("tags", []))


def useful(keywords: object) -> list[str]:
    out: list[str] = []
    for k in keywords if isinstance(keywords, list) else []:
        k = re.sub(r"\s+", " ", str(k).strip().lower())
        if (k not in GENERIC and k not in out and len(k) <= 30
                and re.fullmatch(r"[\w .&/+@#-]+", k)):
            out.append(k)
    return out[:8]


# ── asking the publishers ──────────────────────────────────────────────────

def _get(url: str, limit: int = 400_000) -> str:
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            return r.read(limit).decode("utf-8", "replace")
    except (OSError, ValueError):
        return ""


def _keywords(entry: dict) -> list[str]:
    places = " ".join(str(entry.get(k) or "") for k in ("install", "docs", "registry"))
    package = (re.search(r"npmjs\.com/package/((?:@[\w.-]+/)?[\w.-]+)", places)
               or re.search(r"npx (?:-y )?((?:@[\w.-]+/)?[\w.-]+)", places))
    repo = re.search(r"github\.com/([\w.-]+/[\w.-]+)", places)
    sources = []
    if package:
        sources.append((f"https://registry.npmjs.org/{package[1].replace('/', '%2f')}/latest",
                        json.loads))
    if repo:
        base = f"https://raw.githubusercontent.com/{repo[1].removesuffix('.git')}/HEAD/"
        sources += [(base + "package.json", json.loads),
                    (base + "pyproject.toml", lambda t: tomllib.loads(t).get("project", {}))]
    for url, parse in sources:
        try:
            found = useful(parse(_get(url)).get("keywords"))
        except (ValueError, AttributeError):
            continue
        if found:
            return found
    return []


def _unclear(entry: dict) -> bool:
    name, description, _ = text_of(entry)
    found = sorted(scores(name, description).values(), reverse=True)
    return not found or found[0] < 3 or (len(found) > 1 and found[1] > 0.85 * found[0])


def refresh_tags(servers: list[dict]) -> int:
    directory = json.loads(_get(DIRECTORY, 32 * 1024 * 1024) or "{}")
    listed = {}
    for provider, api in directory.items():
        # The directory gives all of Google's APIs the same two categories.
        if not provider.startswith("googleapis.com"):
            info = api["versions"][api["preferred"]].get("info", {})
            slug = re.sub(r"[^a-z0-9.-]+", "-", provider.lower()).strip("-")
            listed["api-" + slug] = info.get("x-apisguru-categories") or []
    ask = [s for s in servers if s["kind"] != "wrappable" and _unclear(s)]
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        listed.update(zip((s["id"] for s in ask), pool.map(_keywords, ask)))
    for s in servers:
        if listed.get(s["id"]):          # silence never erases what is known
            s["tags"] = listed[s["id"]]
    return sum(1 for s in servers if s.get("tags"))


# ── the curated files, for an install without PyYAML ───────────────────────

def curated_copy() -> str:
    import yaml
    return json.dumps({f.name: {"sha256": hashlib.sha256(f.read_bytes()).hexdigest(),
                                "data": yaml.safe_load(f.read_text(encoding="utf-8"))}
                       for f in sorted(CATALOG_DIR.glob("[!_]*.yaml"))},
                      indent=1, sort_keys=True) + "\n"


# ── the tables ─────────────────────────────────────────────────────────────

def _between(text: str, name: str, body: str) -> str:
    start, end = f"<!-- {name}:start -->", f"<!-- {name}:end -->"
    if start not in text or end not in text:
        raise SystemExit(f"the {name} markers are missing")
    return text[:text.index(start) + len(start)] + "\n" + body + "\n" + text[text.index(end):]


#: Left out: part of an address, or a kind of thing and not a service.
NOT_A_SERVICE = {"gov", "openapi", "cve", "sasportal"}
#: Where the entries themselves don't show how a name is written.
SPELLED = {
    "amazonaws": "AWS", "aws": "AWS", "apisetu.gov.in": "API Setu (India)",
    "epa.gov": "US EPA", "gov.uk": "GOV.UK", "import": "Import.io", "hubapi": "HubSpot",
    "hubspot": "HubSpot",
    "sportsdata": "SportsDataIO", "browseruse": "Browser Use", "brightdata": "Bright Data",
    "n8n": "n8n", "x402": "x402", "npm": "npm", "deutschebahn": "Deutsche Bahn",
    "openbanking": "Open Banking", "pluggedin": "Plugged.in", "opto22": "Opto 22",
    "llamaindex": "LlamaIndex", "googlesearchconsole": "Google Search Console",
    "searchconsole": "Google Search Console", "appleshortcuts": "Apple Shortcuts",
    "shortcuts": "Apple Shortcuts", "powerbi": "Power BI", "tmux": "tmux",
}


def _services(servers: list[dict], top: int = 8) -> str:
    """For each category, the products that most entries are named after."""
    from connectors.taxonomy import CATEGORY_RULES, product_names
    rows = ["| category | services, and how many connectors name them |", "|---|---|"]
    order = Counter(s["category"] for s in servers)
    for cid in sorted((r[0] for r in CATEGORY_RULES), key=lambda c: -order[c]):
        mine = [s for s in servers if s["category"] == cid]
        text = " ".join(s["name"] + " " + s.get("description", "") for s in mine)
        found: dict[str, tuple[set[str], Counter]] = {}
        for word, rx in product_names(cid):
            # "Power BI" and "powerbi", "eBay" and "ebay.com" are one service.
            key = re.sub(r"\.(com|local|io|org|net|cz)$|[\s_-]", "", word)
            if key in NOT_A_SERVICE or key.startswith("mcp") or key.endswith("mcp"):
                continue
            ids, spelled = found.setdefault(SPELLED.get(key, key), (set(), Counter()))
            ids.update(s["id"] for s in mine if rx.search(f"{s['id']} {s['name']}".lower()))
            spelled.update(m.group() for m in re.finditer(rx.pattern, text, re.I)
                           if m.group() != m.group().lower() and "." not in m.group())
        fixed = set(SPELLED.values())
        ranked = sorted((-len(ids), key if key in fixed else
                         sp.most_common(1)[0][0] if sp else key.capitalize())
                        for key, (ids, sp) in found.items() if len(ids) > 1)
        rows.append(f"| `{cid}` | " + " · ".join(f"{w} {-n}" for n, w in ranked[:top]) + " |")
    return "\n".join(rows)


def _routable(counts: dict[str, dict[str, int]], servers: list[dict]) -> str:
    n = sum(1 for s in servers if s["kind"] == "routable")
    first = sorted(counts, key=lambda c: -counts[c]["routable"])[:3]
    none = [f"`{c}`" for c in CATEGORIES if c != "other"
            and not counts.get(c, {}).get("routable")]
    out = (f"Only **{n} of the {len(servers):,}** harvested entries are endpoints an agent can "
           f"connect to today. With the curated services, the most are in "
           + ", ".join(f"`{c}` ({counts[c]['routable']})" for c in first) + ".")
    if none:
        out += " There are none in " + ", ".join(none) + "."
    return out + (" That is the real shape of the ecosystem: a handful of hosted services "
                  "and a very long tail of packages.")


def tables() -> tuple[dict[str, str], dict[str, str]]:
    """What goes between the markers: on the connectors page, and in the README."""
    from connectors import GlobalCatalog
    cat = GlobalCatalog()
    cat.load_curated()
    cat.load_snapshot()
    counts = cat.categories()
    rows = ["| category | covers | total | routable | wrappable | installable |",
            "|---|---|---:|---:|---:|---:|"]
    order = sorted(counts, key=lambda c: (c == "other", -counts[c]["total"], c))
    for c in order:
        n = counts[c]
        rows.append(f"| `{c}` | {CATEGORIES[c]} | {n['total']:,} | {n['routable']:,} | "
                    f"{n['wrappable']:,} | {n['installable']:,} |")
    servers = json.loads(SNAPSHOT.read_text())["servers"]
    snap = Counter(s["category"] for s in servers)
    cells = [f"`{c}` {snap[c]:,}"
             for c in sorted(snap, key=lambda c: (c == "other", -snap[c], c))]
    cells += [""] * (-len(cells) % 4)
    short = ["| | | | |", "|---|---|---|---|"]
    short += ["| " + " | ".join(cells[i:i + 4]) + " |" for i in range(0, len(cells), 4)]
    return ({"categories": "\n".join(rows), "services": _services(servers),
             "routable": _routable(counts, servers)}, {"categories": "\n".join(short)})


def main() -> int:
    check = "--check" in sys.argv
    doc = json.loads(SNAPSHOT.read_text())
    before = {s["id"]: s["category"] for s in doc["servers"]}
    if "--tags" in sys.argv:
        print(f"  {refresh_tags(doc['servers']):,} entries have keywords")
    for s in doc["servers"]:
        s["category"] = classify(*text_of(s))
    moved = sum(1 for s in doc["servers"] if before[s["id"]] != s["category"])
    counts = Counter(s["category"] for s in doc["servers"])
    doc["categories"] = {c: counts[c] for c in CATEGORIES}
    if check and moved:
        print(f"{moved} entries are not where the rules put them; run "
              "python scripts/classify-catalog.py")
        return 1
    if not check:
        SNAPSHOT.write_text(json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n")
        print(f"  {moved:,} of {len(doc['servers']):,} entries moved; "
              f"{counts['other']} have no category")
    page, short = tables()
    stale = []
    copy = curated_copy()
    if not CATALOG_COPY.is_file() or CATALOG_COPY.read_text() != copy:
        stale.append(str(CATALOG_COPY.relative_to(ROOT)))
        if not check:
            CATALOG_COPY.write_text(copy)
    for path, bodies in [(p, page) for p in DOCS] + [(README, short)]:
        text = new = path.read_text()
        for name, body in bodies.items():
            new = _between(new, name, body)
        if new != text:
            stale.append(str(path.relative_to(ROOT)))
            if not check:
                path.write_text(new)
    if stale:
        print(("  out of date: " if check else "  wrote ") + ", ".join(stale))
    return 1 if check and stale else 0


if __name__ == "__main__":
    raise SystemExit(main())
