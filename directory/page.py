"""
directory.page — the list as one HTML page: no script, nothing loaded from elsewhere.

Names, sites and upstreams are written by strangers, so every value goes through _e.
"""
from __future__ import annotations

import time
from html import escape
from typing import Any, Iterable, Mapping, Optional

from . import guide as G
from . import monitor as H
from .book import LIVE, Entry

CSS = """
:root{--bg:#f6f7f5;--card:#fff;--ink:#17201c;--dim:#5d6a64;--line:#d9dfdb;--ok:#0b7a53;--bad:#b3361e;--wait:#8a6400}
@media(prefers-color-scheme:dark){:root{--bg:#0e1412;--card:#161e1b;--ink:#e8eeeb;--dim:#9aa8a1;--line:#2a3531;--ok:#4cc79a;--bad:#ff8a70;--wait:#e0b355}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,sans-serif}
main{max-width:1040px;margin:0 auto;padding:48px 20px 64px}h1{font-size:30px;line-height:1.2;margin:0 0 8px}
h2{font-size:19px;margin:44px 0 10px}p{max-width:66ch;margin:0 0 12px}.dim{color:var(--dim)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:16px;margin-top:24px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px;overflow-wrap:anywhere}
.card h3{font-size:17px;margin:0 0 2px}a{color:inherit}.st{font-weight:600}.live{color:var(--ok)}
.failing{color:var(--bad)}.pending{color:var(--wait)}dl{display:grid;grid-template-columns:auto 1fr;gap:4px 14px;margin:14px 0 0;font-size:14px}
dt{color:var(--dim)}dd{margin:0}code{font:13px ui-monospace,monospace}
form{display:flex;flex-wrap:wrap;gap:10px;margin:14px 0}input,button{font:inherit;padding:10px 12px;border-radius:8px;border:1px solid var(--line)}
input{flex:1 1 260px;background:var(--card);color:var(--ink)}button{background:var(--ink);color:var(--bg);cursor:pointer}
pre{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px;overflow-x:auto;margin:10px 0}
.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,440px),1fr));gap:0 24px}.two>*{min-width:0}h3{font-size:16px;margin:16px 0 4px}
ul{margin:0 0 12px;padding-left:20px;max-width:66ch}nav{display:flex;flex-wrap:wrap;gap:6px 18px;margin:18px 0 0}
.wide{overflow-x:auto;margin:14px 0}table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:8px 14px 8px 0;border-bottom:1px solid var(--line);white-space:nowrap}
th{color:var(--dim);font-weight:500}td.n{font-variant-numeric:tabular-nums}
.tag{--c:var(--dim);color:var(--c);font-weight:600;padding:2px 10px;border-radius:99px;background:color-mix(in srgb,var(--edge,var(--c)) 20%,transparent)}
.good .tag{--c:var(--ok)}.wait .tag{--c:var(--wait)}.gone .tag{--c:var(--bad)}tbody td:first-child{box-shadow:inset 3px 0 var(--edge,transparent);padding-left:12px;white-space:normal;min-width:120px}
.good{--edge:var(--ok)}.wait{--edge:#f0a000}.gone{--edge:var(--bad)}
.said{border-left:3px solid var(--bad);padding:8px 14px;background:var(--card)}.said.good{border-color:var(--ok)}
"""

WORDS = {"live": "Live", "failing": "Failing its checks", "pending": "Not checked yet"}


def _e(v: object) -> str:
    return escape(str(v), quote=True)


def _ago(then: int, now: int) -> str:
    s = max(0, now - then)
    for size, name in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if s >= size:
            n = s // size
            return f"{n} {name}{'s' * (n != 1)} ago"
    return "just now"


def _pre(text: str) -> str:
    return f"<pre><code>{_e(text)}</code></pre>"


def _list(lines: Iterable[str]) -> str:
    return "<ul>" + "".join(f"<li>{_e(x)}</li>" for x in lines) + "</ul>"


def _card(e: Entry, now: int, base: str = "") -> str:
    rows: list[tuple[str, str]] = []
    if e.problem:
        rows.append(("Problem", _e(e.problem)))
    if e.seen:
        s = e.seen
        rows += [("Location", _e(s.site or "not stated")),
                 ("Operator", _e(s.operator or "not stated")),
                 ("Identity", f'<code title="{_e(s.node_id)}">{_e(s.node_id[:18])}…</code>'),
                 ("Tiers", ("Hell, Hearth, Heaven" if s.heaven else
                            "Hell, Hearth (Heaven not set up)" if s.purposes else "not in use")),
                 ("Integrations", _e(", ".join(s.upstreams) or "none"))]
        if s.posture != "enforce":
            rows.append(("Warning", "does not enforce its rules"))
    if base and e.name:
        rows.append(("Also at", f"<code>{_e(e.name)}.{_e(base)}</code>"))
    rows.append(("Checked", _ago(e.checked, now) if e.checked else "never"))
    return (f'<article class="card"><h3><a href="https://{_e(e.domain)}/.well-known/xcp-node.json" '
            f'rel="nofollow noopener">{_e(e.domain)}</a></h3>'
            f'<span class="st {_e(e.state)}">{WORDS[e.state]}</span>'
            f'<span class="dim"> · {"Founding gateway" if e.founding else "Joined the network"}</span>'
            "<dl>" + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows) + "</dl></article>")


def _checks(found: Mapping[str, Any], now: int) -> str:
    def row(name: str, on: str, d: Mapping[str, Any]) -> str:
        kind = H.GROUP.get(d["state"], H.NONE)
        cells = "".join(f'<td class="n">{_e(x)}</td>' for x in H.figures(d))
        tools = f"{d['tools']:,}" if "tools" in d else "–"
        return (f'<tr class="{kind}"><td>{_e(name)}</td><td><span class="tag">{_e(H.shown(d["state"]))}</span></td>'
                f'<td class="n">{tools}</td><td class="n">{_e(on)}</td>{cells}'
                f'<td>{_ago(d["checked"], now) if d.get("checked") else "never"}</td></tr>')
    rows = [row(d["name"], "–" if d["address"] == "own" else str(d["gateways"]), d)
            for d in found["integrations"]]
    own = found["gateways"]
    day = H.figures(own)[0]
    return f"""<h2 id="integrations">Integrations</h2>
<p>What agents can reach through these gateways, each caller with a key of its own. Where it says
“your own address”, the vendor gives each customer a different one, so you need a gateway of your own.</p>
<p><strong>{_e(H.counts(found["integrations"]))}</strong></p>
<p class="{H.GROUP.get(own["state"], H.NONE)}">The gateways themselves: <span class="tag">{_e(H.shown(own["state"]))}</span>{f" {day} available in 24 hours" if day != "–" else ""}</p>
<div class="wide"><table><thead><tr><th>Integration</th><th>State</th><th>Tools</th><th>Live gateways</th>
<th>Available, 24 hours</th><th>7 days</th><th>Typical time</th><th>Last check</th></tr></thead>
<tbody>{"".join(rows)}</tbody></table></div>
<p class="dim">{_e(H.MEANING)}</p>"""


def render(name: str, entries: Iterable[Entry], every: int, said: str = "", good: bool = False,
           now: Optional[int] = None, url: str = "", base: str = "",
           privacy: str = "", checks: Optional[Mapping[str, Any]] = None) -> str:
    entries, now = list(entries), now or int(time.time())
    live = sum(e.state == "live" for e in entries)
    told = f'<p class="said{" good" * good}" role="status">{_e(said)}</p>' if said else ""
    gateway = next((e.domain for e in entries if e.state == LIVE), "GATEWAY")
    run = G.run_commands(url)
    notice = (f'<p><a href="{_e(privacy)}">Privacy notice</a>: what is kept about you, and how to object.</p>'
              if privacy else "")
    forward = (f"<p>It also gets a name under {_e(base)}, made from its own, that leads straight to "
               "it while it passes its checks.</p>") if base else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{_e(name)}</title>
<meta name="description" content="Public XCP gateways that AI agents may use, and how to run one.">
<link rel="icon" href="/favicon.ico" sizes="16x16 32x32 48x48"><link rel="icon" type="image/png" href="/icon.png" sizes="192x192">
<link rel="alternate" type="text/markdown" href="/index.md"><link rel="alternate" type="application/json" href="/v1/nodes">
<style>{CSS}</style></head><body><main>
<h1>{_e(name)}</h1>
<p>{live} of {len(entries)} gateways are live. Each one is checked from here every {every} seconds.</p>
<p class="dim">{_e(G.MEANING)}</p>
<nav>{'<a href="#integrations">Integrations</a>' if checks else ""}<a href="#use">Use a gateway</a><a href="#run">Run a gateway</a><a href="#agents">For agents and programs</a><a href="{G.SITE}">Documentation</a></nav>
{told}<section class="grid">{"".join(_card(e, now, base) for e in entries)}</section>{_checks(checks, now) if checks else ""}
<h2 id="use">Use a gateway</h2>
<p>A gateway stands between AI agents and tools, and decides call by call what an agent may do. Anyone may use these.</p>
{_pre(G.join_commands(gateway))}{_list(n.replace("GATEWAY", gateway) for n in G.JOIN_NOTES)}
<p>How far a caller gets depends on what it proves:</p>
<ul>{"".join(f"<li><strong>{_e(n)}</strong>: {_e(what)}</li>" for n, _, what in G.TIERS)}</ul>
<p><a href="{G.DOCS}open-door.md">How to enter Hearth</a></p>
<h2 id="run">Run a gateway</h2>
<p>First, a certificate for its name:</p>{_pre(G.CERT)}
<div class="two"><section><h3>With PyPI</h3><p class="dim">{_e(run["pypi"][0])}</p>{_pre(run["pypi"][1])}</section>
<section><h3>With npm</h3><p class="dim">{_e(run["npm"][0])}</p>{_pre(run["npm"][1])}</section></div>
{_list(G.RUN_NOTES)}
<p>For several regions, see <a href="{G.SOURCE}/blob/main/deploy/aws/README.md">the AWS deployment</a>.</p>
<h2 id="add">Add a gateway that is already running</h2>
<p>Enter its domain. It is checked at once and listed if it passes.</p>{forward}
<form method="post" action="/"><input name="domain" required maxlength="253" autocapitalize="none" spellcheck="false"
placeholder="gateway.example.org" aria-label="Gateway domain"><button>Check and list</button></form>
<h2 id="agents">For agents and programs</h2>
<dl><dt>MCP server</dt><dd><code>{_e(url)}/mcp</code>, no sign-in</dd>
<dt>List as JSON</dt><dd><a href="/v1/nodes"><code>/v1/nodes</code></a></dd>
<dt>This page as Markdown</dt><dd><a href="/index.md"><code>/index.md</code></a></dd>
<dt>API description</dt><dd><a href="/openapi.json"><code>/openapi.json</code></a></dd>
<dt>For language models</dt><dd><a href="/llms.txt"><code>/llms.txt</code></a></dd></dl>
<p class="dim" style="margin-top:14px">Verify a gateway yourself before you trust it:
this list can be wrong, and nothing in XCP depends on it.</p>{notice}
</main></body></html>"""
