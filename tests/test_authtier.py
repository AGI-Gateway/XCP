"""test_authtier.py — placing MCP servers in tiers by how they authenticate."""
from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from connectors import authtier as A
from trust.standing import Reach

OAUTH = {"method": "oauth2_auth_code"}


@pytest.mark.parametrize("auth,tier,evidence", [
    ({"method": "api_key"}, "hell", "declared"),
    ({**OAUTH, "token_lifetime": "never", "lifetime_source": "u"}, "hell", "confirmed"),
    ({**OAUTH, "token_lifetime": 86401}, "hell", "declared"),
    ({**OAUTH, "token_lifetime": 86400, "lifetime_source": "u"}, "hearth", "confirmed"),
    ({**OAUTH, "token_lifetime": "short", "lifetime_source": "u"}, "hearth", "confirmed"),
    (OAUTH, "hearth", "declared"),
    ({**OAUTH, "certificate_bound": True}, "heaven", "declared"),
    # Binding is no excuse for a token that outlives its welcome.
    ({**OAUTH, "certificate_bound": True, "token_lifetime": "never"}, "hell", "declared"),
    ({"method": "mtls"}, None, "none"),
    ({"method": "none"}, None, "none"),
])
def test_curated_connectors(auth, tier, evidence):
    p = A.from_connector(auth)
    assert (p.tier, p.evidence) == (tier, evidence)


@pytest.mark.parametrize("schemes,tier", [
    ({"k": {"type": "apiKey", "name": "X-Key"}}, "hell"),
    ({"b": {"type": "http", "scheme": "Basic"}}, "hell"),
    ({"b": {"type": "basic"}}, "hell"),
    ({"o": {"type": "oauth2"}}, "hearth"),
    ({"o": {"type": "openIdConnect"}}, "hearth"),
    ({"o": {"type": "oauth2"}, "k": {"type": "apiKey", "name": "key"}}, "hell"),
    ({"o": {"type": "oauth2"}, "b": {"type": "http", "scheme": "bearer"}}, None),
    ({"hmac": {"type": "apiKey", "name": "Authorization",
               "x-amazon-apigateway-authtype": "awsSigv4"}}, None),
    ({"Bearer": {"type": "apiKey", "name": "Authorization"}}, None),
    ({}, None), (None, None),
])
def test_published_specs(schemes, tier):
    assert A.from_schemes(schemes).tier == tier


def test_live_metadata():
    guard = {"authorization_servers": ["https://a"]}
    bound = "tls_client_certificate_bound_access_tokens"
    assert A.from_metadata(guard).tier == "hearth"
    assert A.from_metadata({**guard, bound: True}).tier == "heaven"
    assert A.from_metadata({**guard, bound: "yes"}).tier == "hearth"
    assert A.from_metadata({bound: True}).tier is None
    assert A.from_metadata(None).tier is None


def test_probe_asks_the_well_known_address_and_silence_is_not_an_answer(monkeypatch):
    spec = importlib.util.spec_from_file_location(
        "bat", ROOT / "scripts/build-auth-tiers.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    assert m.metadata_url("https://x.dev/api/mcp/") == \
        "https://x.dev/.well-known/oauth-protected-resource/api/mcp"

    def down(*a, **k):
        raise OSError("unreachable")
    monkeypatch.setattr(m.urllib.request, "urlopen", down)
    assert m.probe({"id": "x", "endpoint": "https://x.dev/mcp"}) == ("x", None)


def test_every_entry_is_placed_and_the_published_table_is_true():
    places = A.placements()
    counts = A.summary(places)
    order = ("curated", "wrappable", "routable", "installable")
    for doc in ("connectors/README.md", "docs/connectors.md"):
        text = (ROOT / doc).read_text()
        for label, tier in (("**Heaven**", "heaven"), ("**Hearth**", "hearth"),
                            ("**Hell**", "hell"), ("*Undetermined*", "undetermined")):
            row = next(ln for ln in text.splitlines()
                       if ln.startswith(f"| {label} |") and ln.count("|") == 7)
            nums = [int(c.replace(",", "")) for c in re.findall(r"[\d,]+", row)[-4:]]
            assert nums == [counts[k][tier] for k in order], f"{doc}: {label}"
    assert all(p["tier"] or p["evidence"] == "none" for p in places.values())


def test_confirmed_means_a_source_is_named():
    import yaml
    for f in (ROOT / "connectors/catalog").glob("[a-z]*.yaml"):
        auth = yaml.safe_load(f.read_text())["auth"]
        if "token_lifetime" in auth:
            assert auth["lifetime_source"].startswith("https://"), f.name
            assert auth["lifetime_checked"], f.name


def test_reach_keeps_dangerous_servers_from_penitent_agents():
    r = A.reach(["github", "stripe=pay", "square", "notion"])
    assert r == {"tool:github.*": "hell", "tool:pay.*": "hearth",
                 "tool:square.*": "hearth", "tool:notion.*": "hearth"}
    assert A.reach(["stripe"], open_sensitive=True) == {"tool:stripe.*": "hell"}
    assert Reach(r).tier_of("tool:pay.refund").value == "hearth"
    for bad in ("nope", "api-1forge.com"):
        with pytest.raises(ValueError):
            A.reach([bad])


def test_no_category_that_can_do_harm_is_opened():
    from connectors.taxonomy import CATEGORIES
    assert A.SENSITIVE <= set(CATEGORIES), "a guarded category was renamed or removed"
    places = A.placements()
    weak = {k: p for k, p in places.items() if p["tier"] == "hell"}
    got = A.reach([f"{sid}=s{i}" for i, sid in enumerate(weak)])
    for i, (sid, p) in enumerate(weak.items()):
        guarded = p["category"] in A.SENSITIVE or p.get("sensitive")
        assert got[f"tool:s{i}.*"] == ("hearth" if guarded else "hell"), sid
    # What a mistake would cost most: unknown, a shell, and people's documents.
    assert {"other", "system-control", "government-law", "health"} <= A.SENSITIVE
    # Shopify takes money, whatever category it is in.
    assert places["shopify"]["sensitive"]


def test_command_line():
    run = lambda *a: subprocess.run([sys.executable, str(ROOT / "xcp"), "catalog", *a],
                                    capture_output=True, text=True, cwd=ROOT)
    ok = run("--reach", "github, notion")
    assert json.loads(ok.stdout)["tool:notion.*"] == "hearth"
    bad = run("--reach", "nope")
    assert bad.returncode == 1 and not bad.stdout and "nope" in bad.stderr
    assert "undetermined" in run("--auth-tiers").stdout


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
