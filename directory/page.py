"""
directory.page — the list as one HTML page: no script, nothing loaded from elsewhere.

Names, sites and upstreams are written by strangers, so every value goes through _e.
"""
from __future__ import annotations

import time
from html import escape
from typing import Iterable, Optional

from .book import Entry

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


def _card(e: Entry, now: int) -> str:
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
    rows.append(("Checked", _ago(e.checked, now) if e.checked else "never"))
    return (f'<article class="card"><h3><a href="https://{_e(e.domain)}/.well-known/xcp-node.json" '
            f'rel="nofollow noopener">{_e(e.domain)}</a></h3>'
            f'<span class="st {_e(e.state)}">{WORDS[e.state]}</span>'
            f'<span class="dim"> · {"Founding gateway" if e.founding else "Joined the network"}</span>'
            "<dl>" + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows) + "</dl></article>")


def render(name: str, entries: Iterable[Entry], every: int, said: str = "", good: bool = False,
           now: Optional[int] = None) -> str:
    entries, now = list(entries), now or int(time.time())
    live = sum(e.state == "live" for e in entries)
    told = f'<p class="said{" good" * good}" role="status">{_e(said)}</p>' if said else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{_e(name)}</title>
<style>{CSS}</style></head><body><main>
<h1>{_e(name)}</h1>
<p>{live} of {len(entries)} gateways are live. Each one is checked from here every {every} seconds.</p>
<p class="dim">Listed means that the domain, its certificate and its signed identity belong together.
It is not an endorsement. Operator, location and integrations are what each gateway says about itself.</p>
{told}<section class="grid">{"".join(_card(e, now) for e in entries)}</section>
<h2>Add your gateway</h2>
<p>Run a gateway with a public node record, then enter its domain. It is checked at once and listed if it passes.</p>
<form method="post" action="/"><input name="domain" required maxlength="253" autocapitalize="none" spellcheck="false"
placeholder="gateway.example.org" aria-label="Gateway domain"><button>Check and list</button></form>
<h2>For programs</h2>
<p>The same list is at <a href="/v1/nodes"><code>/v1/nodes</code></a>. Verify a gateway yourself before you trust it:
this list can be wrong, and nothing in XCP depends on it.</p>
</main></body></html>"""
