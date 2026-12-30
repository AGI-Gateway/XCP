"""
connectors.authtier — place an MCP server in a tier by how it authenticates.

    HELL     a plain API key, or any credential that works like one: a password,
             or a "bearer token" that lasts longer than a day
    HEARTH   an OAuth bearer token that expires within a day
    HEAVEN   OAuth whose token is bound to the client's certificate (RFC 8705),
             so a stolen token is useless without the private key

OAuth IS NOT A TIER BY ITSELF
-----------------------------
A method says how a token is obtained, not how long a thief can use it. Slack
and GitHub OAuth-app tokens do not expire by default and Figma's last 90 days,
so all three stand with the API keys. Hearth therefore records whether a short
lifetime was CONFIRMED in vendor documentation or only DECLARED as OAuth.

When a server accepts several methods the weakest one counts, because that is
the one an attacker would use. When nothing is known the answer is None, never a
guess; the gateway then treats the target as Hearth, out of reach of Hell.

WHAT A TIER HERE DOES NOT SAY
-----------------------------
It grades the credential, not the danger. Under XCP_REACH, Hell is the tier that
penitent agents CAN reach, so placing an API-key server there opens it to the
least trusted callers. `reach()` therefore holds servers that touch money,
machines or people's records at Hearth unless told otherwise, and also those
whose category is unknown.

Status: XCP is a draft proposal.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Optional

SHORT_LIVED = 86400          # seconds: a day
DATA = Path(__file__).resolve().parent / "snapshot" / "auth.json"

HELL, HEARTH, HEAVEN = "hell", "hearth", "heaven"

#: Never opened to penitent agents just because their credential is weak.
SENSITIVE = {
    "finance-payments", "business-operations",                      # money, contracts
    "cloud-infra", "networking", "security", "system-control",      # machines
    "health", "government-law",                                     # people's records
    "other",                                                        # nobody knows
}


@dataclass(frozen=True)
class Placement:
    tier: Optional[str]       # None: not enough evidence
    evidence: str             # confirmed | declared | none
    why: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _span(seconds: int) -> str:
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size and seconds % size == 0:
            n = seconds // size
            return f"{n} {unit}{'' if n == 1 else 's'}"
    return f"{seconds} seconds"


def from_connector(auth: dict[str, Any]) -> Placement:
    """Place a curated connector from the `auth` block of its YAML."""
    method = str(auth.get("method", "none"))
    life = auth.get("token_lifetime")      # seconds | never | short | None
    source = "confirmed" if auth.get("lifetime_source") else "declared"
    if method == "api_key":
        return Placement(HELL, source, "plain API key")
    if method.startswith("oauth2") or method == "oidc":
        if life == "never":
            return Placement(HELL, source, "OAuth, but the token does not expire "
                                           "by default")
        if isinstance(life, int) and life > SHORT_LIVED:
            return Placement(HELL, source, f"OAuth, but the token lasts {_span(life)}")
        if auth.get("certificate_bound") is True:
            return Placement(HEAVEN, source, "OAuth token bound to the client "
                                             "certificate")
        if isinstance(life, int):
            return Placement(HEARTH, source, f"OAuth token lasts {_span(life)}")
        if life == "short":
            return Placement(HEARTH, source, "vendor calls the OAuth token "
                                             "short-lived")
        return Placement(HEARTH, "declared", "OAuth; token lifetime not confirmed")
    return Placement(None, "none", f"{method} is none of the three methods")


def from_schemes(schemes: dict[str, Any]) -> Placement:
    """Place an API from its OpenAPI security schemes. The weakest one counts."""
    static, oauth, other = [], [], []
    for key, s in (schemes or {}).items():
        if not isinstance(s, dict):
            continue
        kind = str(s.get("type", ""))
        scheme = str(s.get("scheme", "")).lower()
        if kind == "apiKey":
            hint = f"{key} {s.get('description', '')}".lower()
            if str(s.get("x-amazon-apigateway-authtype", "")).startswith("aws"):
                other.append("AWS request signing")
            elif (str(s.get("name", "")).lower() == "authorization"
                  and any(w in hint for w in ("bearer", "jwt", "oauth"))):
                other.append("bearer token, lifetime not stated")
            else:
                static.append("API key")
        elif kind == "basic" or (kind == "http" and scheme == "basic"):
            static.append("password")
        elif kind in ("oauth2", "openIdConnect"):
            oauth.append("OAuth")
        elif kind == "http" and scheme == "bearer":
            other.append("bearer token, lifetime not stated")
        else:
            other.append(f"{scheme or kind or 'unknown'} scheme")
    if static:
        return Placement(HELL, "declared", "accepts " + " or ".join(sorted(set(static))))
    if other:
        return Placement(None, "none", "; ".join(sorted(set(other))))
    if oauth:
        return Placement(HEARTH, "declared", "OAuth; token lifetime not confirmed")
    # Silence in a spec is not a statement that the API is open.
    return Placement(None, "none", "the spec declares no security scheme")


def from_metadata(meta: Any) -> Placement:
    """
    Place a live server from its RFC 9728 protected-resource metadata, which is
    where an MCP server says which OAuth server guards it.
    """
    if not (isinstance(meta, dict) and meta.get("authorization_servers")):
        return Placement(None, "none", "publishes no OAuth metadata")
    if meta.get("tls_client_certificate_bound_access_tokens") is True:
        return Placement(HEAVEN, "declared", "publishes certificate-bound tokens")
    return Placement(HEARTH, "declared", "OAuth; token lifetime not confirmed")


def placements() -> dict[str, dict[str, Any]]:
    """Every catalog entry: id -> {kind, category, tier, evidence, why}."""
    from .loader import CATALOG_DIR, _load_yaml, parse_entry
    root = Path(__file__).resolve().parent
    found = json.loads(DATA.read_text(encoding="utf-8"))["placements"]
    out: dict[str, dict[str, Any]] = {}
    snap = json.loads((root / "snapshot" / "servers.json").read_text(encoding="utf-8"))
    for e in snap["servers"]:
        tier, evidence, why = found.get(
            e["id"], (None, "none", "the index says nothing about authentication"))
        out[e["id"]] = {"kind": e["kind"], "category": e["category"], "tier": tier,
                        "evidence": evidence, "why": why}
    for path in sorted(CATALOG_DIR.glob("*.yaml")):
        if path.name.startswith("_"):
            continue
        data = _load_yaml(path)
        entry = parse_entry(data, path.name)
        out[entry.id] = {
            "kind": "curated", "category": entry.category,
            # The connector's own author already said writes need the top cell.
            "sensitive": entry.min_write_tier == "A2xH2",
            **from_connector(data.get("auth") or {}).to_dict()}
    return out


def summary(places: dict[str, dict[str, Any]]) -> dict[str, Counter]:
    out: dict[str, Counter] = {}
    for p in places.values():
        out.setdefault(p["kind"], Counter())[p["tier"] or "undetermined"] += 1
    return out


def reach(servers: Iterable[str], *, open_sensitive: bool = False) -> dict[str, str]:
    """
    An XCP_REACH list for the servers a gateway connects to, each a catalog id or
    `id=name` if the gateway calls it something else. Undetermined servers are
    left out, which the gateway reads as Hearth.
    """
    places, out = placements(), {}
    for item in servers:
        sid, _, name = item.partition("=")
        name = name or sid
        if sid not in places:
            raise ValueError(f"{sid!r} is not in the catalog")
        if "." in name:
            raise ValueError(f"a gateway server name may not contain a dot; write "
                             f"{sid}=name")
        p = places[sid]
        tier = p["tier"]
        if tier is None:
            continue
        guarded = p.get("sensitive") or p["category"] in SENSITIVE
        if tier == HELL and guarded and not open_sensitive:
            tier = HEARTH
        out[f"tool:{name}.*"] = tier
    return out
