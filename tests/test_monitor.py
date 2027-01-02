"""
Synthetic checks of the integrations: the agents that make them, what the directory keeps
and shows of them, and one check through a real gateway.

    python tests/test_monitor.py
"""
from __future__ import annotations

import http.server
import json
import re
import ssl
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "deploy" / "agentcore")]

from cryptography.hazmat.primitives import serialization as ser     # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519       # noqa: E402

import test_directory as D                                          # noqa: E402
from directory import monitor as H                                  # noqa: E402
from ops.run_gateway import VENDORS                                 # noqa: E402
from trust import vouch as V                                        # noqa: E402

sys.modules["vouch"] = V            # beside main.py once it is packed (deploy.sh)
import main as A                                                    # noqa: E402
import probes as P                                                  # noqa: E402
import template as T                                                # noqa: E402

pki = D.pki
DIR, GW = "https://dir.example", "gw.acme.example"
KEY = ed25519.Ed25519PrivateKey.generate()
PEM = KEY.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()).decode()


def public(key=KEY):
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": V._u64(key.public_key().public_bytes(
        ser.Encoding.Raw, ser.PublicFormat.Raw))}
    return json.dumps({"keys": [{**jwk, "kid": V.thumbprint(jwk), "use": "sig"}]})


KNOWN = [{"id": "github", "name": "GitHub", "address": "shared"},
         {"id": "linear", "name": "Linear", "address": "shared"},
         {"id": "zendesk", "name": "Zendesk", "address": "own"}]


class Kept:
    """The directory's side, with a clock."""

    def __init__(self, tmp_path):
        (tmp_path / "keys.json").write_text(public())
        self.now, self.at = time.time(), tmp_path
        self.c = self.open()

    def open(self):
        return H.Checks(str(self.at / "keys.json"), DIR, str(self.at / "checks"), known=KNOWN,
                        clock=lambda: self.now)

    def say(self, why="", ms=100, key=KEY, who=DIR, gateway=GW, name="github", **more):
        body = json.dumps({"integration": name, "gateway": gateway, "at": int(self.now), "why": why,
                           "ms": None if H.WHY.get(why) not in ("ok", "reached") else ms, "every": 900, **more}).encode()
        h = V.sign_request(key, who, method="POST", authority="dir.example", path=H.PATH, body=body,
                           now=int(self.now))
        return D.run(self.c.report({k.lower(): v for k, v in h.items()}, body, [GW, "b.example"]))

    def state(self, name="github"):
        return next(d for d in self.c.listed({}) if d["id"] == name)


@pytest.fixture
def kept(tmp_path):
    return Kept(tmp_path)


# ── what the directory takes ──

def test_only_the_directorys_own_agents_report(kept):
    other = ed25519.Ed25519PrivateKey.generate()
    assert kept.say(key=other)[0] == 401
    assert kept.say(who="https://evil.example", key=other)[0] == 401
    assert D.run(kept.c.report({}, b"{}", [GW]))[0] == 401
    assert kept.state()["state"] == H.UNTESTED
    assert kept.say()[0] == 200
    assert kept.say()[0] == 409, "the same report twice"


@pytest.mark.parametrize("bad", [
    {"name": "nobody"}, {"name": "zendesk"}, {"gateway": "other.example"}, {"why": "because <b>"},
    {"at": 1}, {"at": "now"}, {"ms": -1}, {"ms": "fast"}, {"ms": None}, {"every": 1}, {"account": "me"},
    {"tools": 0}, {"tools": "41"}, {"tools": True}, {"why": "reached", "tools": 4},
    {"why": "vendor", "ms": 5}])
def test_a_report_holds_only_what_it_may(kept, bad):
    if bad == {"why": "vendor", "ms": 5}:
        kept_ms = json.dumps({"integration": "github", "gateway": GW, "at": int(kept.now),
                              "why": "vendor", "ms": 5, "every": 900})
        with pytest.raises(ValueError):
            kept.c._read(json.loads(kept_ms), {GW})
        return
    assert kept.say(**bad)[0] == 400
    assert not any(kept.c.seen.values())


def test_a_private_key_or_an_address_without_tls_stops_the_start(tmp_path):
    f = tmp_path / "k"
    f.write_text(json.dumps({"keys": [{"kty": "OKP", "d": "secret"}]}))
    with pytest.raises(RuntimeError, match="public"):
        H.Checks(str(f), DIR, known=[])
    with pytest.raises(RuntimeError, match="XCP_DIRECTORY_URL"):
        H.Checks(str(f), "", known=[])


# ── what it shows ──

def test_nothing_is_healthy_until_a_call_has_succeeded(kept):
    assert kept.state()["state"] == H.UNTESTED and kept.state("zendesk")["state"] == H.OWN
    kept.say("rate_limited")
    assert kept.state()["state"] == H.UNTESTED and "day" not in kept.state()
    kept.now += 900
    kept.say("reached", ms=7)
    d = kept.state()
    assert d["state"] == H.REACHABLE and "not tested" in d["state"] and d["day"]["medianMs"] == 7
    kept.now += 900
    kept.say(ms=90)
    d = kept.state()
    assert d["state"] == H.HEALTHY and d["day"]["medianMs"] == 90, "two kinds of time in one figure"
    # A key that ran out is not health either, and not the vendor's fault.
    kept.now += 900
    kept.say("reached", ms=7)
    assert kept.state()["state"] == H.REACHABLE and kept.state()["day"]["availability"] == 100


def test_the_figures_add_up_and_silence_is_not_health(kept):
    for i in range(20):
        kept.now += 900
        kept.say("vendor" if i == 3 else "", ms=(i + 1) * 10)
    d = kept.state()
    assert d["state"] == H.HEALTHY and d["day"] == {
        "checks": 20, "answered": 19, "availability": 95.0, "medianMs": 110, "p95Ms": 200}
    assert H.figures(d) == ("95%", "95%", "110 ms")
    kept.now += 900
    kept.say("timeout", gateway="b.example")
    assert kept.state()["state"] == H.DEGRADED
    kept.now += 900
    kept.say("gateway")
    assert kept.state()["state"] == H.FAILING
    kept.now += 3 * 86400
    d = kept.state()
    assert d["state"] == H.STALE and d["day"] == {"checks": 0, "answered": 0}
    assert H.figures(d)[0] == "–"
    kept.now += 5 * 86400
    assert kept.state()["state"] == H.UNTESTED


def test_the_healthy_come_first_and_the_largest_of_them_at_the_top(kept):
    names = ["a", "b", "c", "d", "e", "f", "g"]
    kept.c.known = [{"id": n, "name": n.upper(), "address": "shared"} for n in names] + KNOWN[-1:]
    kept.c._names = set(names)
    for n, why, more in (("a", "vendor", {}), ("b", "reached", {}), ("c", "", {"tools": 9}), ("d", "", {}),
                         ("e", "", {"tools": 154}), ("f", "", {})):
        assert kept.say(why, name=n, **more)[0] == 200
    kept.say("timeout", name="f", gateway="b.example")
    rows = kept.c.listed({})
    assert [r["id"] for r in rows] == ["e", "c", "d", "b", "f", "a", "g", KNOWN[-1]["id"]]
    assert [H.GROUP.get(r["state"], H.NONE) for r in rows] == (
        ["good"] * 3 + ["wait"] * 2 + ["gone"] + ["none"] * 2)
    assert H.counts(rows) == "3 healthy · 1 reachable, not signed in · 1 partly available · 1 not available"
    kept.now += 900
    kept.say("reached", name="e")
    assert "tools" not in kept.state("e"), "a count from when the key still worked"


def test_nearly_all_is_not_shown_as_all(kept):
    kept.c.seen = {"github": {GW: [[int(kept.now) - 5000 + i, "failing" if i == 9 else "ok",
                                    "vendor" if i == 9 else "", None if i == 9 else 5, 900]
                                   for i in range(4000)]}}
    assert kept.state()["day"]["availability"] == 99.9


def test_it_keeps_a_week_over_a_restart(kept):
    kept.say()
    kept.c = kept.open()
    assert kept.state()["state"] == H.HEALTHY
    kept.now += 8 * 86400
    kept.say(name="linear")
    assert set(json.loads((kept.at / "checks").read_text())) == {"linear"}


def test_people_and_programs_see_it_labelled(kept, monkeypatch):
    from fastapi.testclient import TestClient
    import directory.app as app
    w = D.World()
    w.nodes[GW] = D.seen(upstreams=["github"])
    b = D.Book(w.check, [], clock=lambda: w.now)
    D.run(b.join(GW))
    monkeypatch.setattr(app, "BOOK", b)
    monkeypatch.setattr(app, "URL", DIR)
    with TestClient(app.app, base_url=DIR) as c:
        for at in (H.PATH, V.DIRECTORY):
            assert c.get(at).status_code == 404
        assert c.post(H.PATH, json={}).status_code == 404
        assert "Synthetic" not in c.get("/", headers={"accept": "text/html"}).text
        monkeypatch.setattr(app, "CHECKS", kept.c)
        b.entries[GW].state = "live"
        body = json.dumps({"integration": "github", "gateway": GW, "at": int(kept.now), "why": "",
                           "ms": 321, "every": 900, "tools": 41}).encode()
        h = V.sign_request(KEY, DIR, method="POST", authority="dir.example", path=H.PATH, body=body)
        assert c.post(H.PATH, content=body, headers=h).status_code == 200
        d = c.get(H.PATH).json()
        assert d["kind"] == "synthetic monitoring" and d["integrations"][0]["gateways"] == 1
        assert [i["state"] for i in d["integrations"]] == ["healthy", "not tested", "your own address"]
        assert d["integrations"][0]["tools"] == 41
        page, text = c.get("/", headers={"accept": "text/html"}).text, c.get("/index.md").text
        for shown in (page, text):
            assert "100%" in shown and "% of " not in shown and "95% within" not in shown
        for t in (page, text):
            assert "1 healthy · 0 reachable, not signed in · 0 not available" in t and "41" in t
            assert "Synthetic monitoring" in t and "321 ms" in t and "100%" in t
        assert "<script" not in page
        r = c.get(V.DIRECTORY)
        assert r.json() == json.loads(public()) and "signatures-directory" in r.headers["content-type"]


def test_the_catalog_and_the_gateways_offer_the_same():
    shared = {c["id"] for c in H.catalog() if c["address"] == "shared"}
    assert shared == set(VENDORS) == set(P.PROBES) and len(P.AGENTS) == 17 and len(H.catalog()) == 21
    from connectors.loader import load_catalog
    for e in load_catalog():
        if e.id in VENDORS:
            assert e.endpoint_url == VENDORS[e.id][0], e.id


# ── the agents ──

def test_an_agent_calls_only_what_reads():
    def tool(name, **hints):
        return {"name": name, "annotations": hints, "inputSchema": {"required": []}}
    assert A.choose("github", [tool("create_issue"), tool("get_me")]) == ("get_me", {})
    for tools in ([], [tool("create_issue")], [tool("get_me", readOnlyHint=False)],
                  [tool("get_me", destructiveHint=True)],
                  [{"name": "get_me", "inputSchema": {"required": ["account"]}}], [None, {"name": 3}]):
        assert A.choose("github", tools) is None


def test_every_gateway_gets_its_turn():
    gws = ["a", "b", "c"]
    for name in P.AGENTS:
        assert {A.turn(name, gws, 900, t * 900.0) for t in range(3)} == set(gws)


class Params(dict):
    def put(self, k, v):
        self[k] = v


def test_keys_are_sent_the_way_each_vendor_wants(monkeypatch):
    s = Params(github="k", sentry="k", atlassian="Basic abc")
    assert [A.credential(s, n) for n in ("github", "sentry", "atlassian")] == \
        ["Bearer k", "Sentry-Bearer k", "Basic abc"]
    with pytest.raises(A.Found, match="no_key"):
        A.credential(s, "linear")
    from protocol import upstream_auth as U
    for name, want in (("sentry", "Sentry-Bearer k"), ("atlassian", "Basic abc")):
        assert U.credential_headers({name: "bearer"}, name, A.credential(s, name)) == {"Authorization": want}


def test_a_refresh_token_is_used_once_and_the_next_one_kept(monkeypatch):
    asked = []

    def ask(url, data, headers, tls=None):
        asked.append(data)
        return 200, json.dumps({"access_token": f"a{len(asked)}", "refresh_token": "r2", "expires_in": 3600})
    monkeypatch.setattr(A, "ask", ask)
    s = Params(asana=json.dumps({"token_url": "https://t.example", "client_id": "c", "client_secret": "s",
                                 "refresh_token": "r1"}))
    assert A.credential(s, "asana") == "Bearer a1" == A.credential(s, "asana") and len(asked) == 1
    assert json.loads(s["asana"])["refresh_token"] == "r2"
    monkeypatch.setattr(A, "ask", lambda *a: (400, '{"error":"invalid_grant"}'))
    s["asana"] = json.dumps({**json.loads(s["asana"]), "until": 0})
    with pytest.raises(A.Found, match="no_key"):
        A.credential(s, "asana")


def test_other_tools_need_a_certificate_whose_purpose_names_them(monkeypatch):
    made = []
    monkeypatch.setattr(A, "_tls", lambda mine: mine)
    monkeypatch.setattr(A, "enrol", lambda gateway, name, *_: made.append(name) or {
        "until": 90_000, "scopes": P.scopes(name)})
    s = Params({"signing-key": PEM, "github/gw": json.dumps({"until": 90_000})})    # of before
    for _ in range(2):
        A.standing(s, "github", "gw", DIR, 0)
    assert len(made) == 1
    monkeypatch.setitem(P.PROBES, "github", [("get_me", {}), ("whoami", {})])
    A.standing(s, "github", "gw", DIR, 0)
    assert len(made) == 2


class Vendor(http.server.BaseHTTPRequestHandler):
    called: list = []

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["content-length"])))
        ok = self.headers.get("Authorization") == "Bearer good"
        if req["method"] == "tools/list":
            result = {"tools": [{"name": "get_me", "inputSchema": {"type": "object"}},
                                {"name": "delete_repo", "inputSchema": {"type": "object"}}]}
        else:
            if ok and req["method"] == "tools/call":
                Vendor.called.append(req["params"]["name"])
            result = {"content": [{"type": "text", "text": "private-account-name"}]}
        out = json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": result} if ok else {}).encode()
        # As Notion does with a key of a kind that it has, but doesn't take here.
        other = self.headers.get("Authorization") == "Bearer another-kind"
        self.send_response(200 if ok else 403 if other else 401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


def test_a_check_through_a_real_gateway(pki, tmp_path, monkeypatch, capsys):
    """Joins Hearth as the directory, calls the vendor with its own key, and says only how it went."""
    from trust.door import prepare
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Vendor)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    (tmp_path / "web.json").write_text(json.dumps({DIR + V.DIRECTORY: public()}))
    (tmp_path / "reach.json").write_text('{"tool:github.*": "hearth"}')
    port = D.free()
    at = f"http://127.0.0.1:{srv.server_port}/mcp"
    n = D.Node(pki, tmp_path / "n", 0, port, XCP_OPEN_DOOR=str(tmp_path / "door"),
               XCP_REACH=str(tmp_path / "reach.json"), XCP_MANDATE_SIGNERS="",
               XCP_UPSTREAMS=json.dumps({"github": at, "linear": at}),
               XCP_UPSTREAM_AUTH='{"github":"bearer","linear":"bearer"}',
               XCP_CLIENT_CA_BUNDLE=prepare(str(tmp_path / "door")))
    n.code = ("import json as j, trust.vouch as v\n"
              "async def get(url):\n"
              f"    return j.load(open({str(tmp_path / 'web.json')!r}))[url].encode()\n"
              "v.Voucher.__init__.__kwdefaults__['get'] = get\n") + n.code
    gateway, real, reports = f"localhost:{port}", A.ask, []

    def ask(url, data, headers, tls=None):
        if url == DIR + H.PATH:
            reports.append(json.loads(data))
            return 200, "{}"
        if tls is None:
            tls = ssl.create_default_context(cafile=str(pki / "ca.pem"))
        else:
            tls.load_verify_locations(str(pki / "ca.pem"))
        return real(url, data, headers, tls)
    monkeypatch.setattr(A, "ask", ask)
    monkeypatch.setenv("no_proxy", "localhost")
    s = Params({"signing-key": PEM, "github": "good"})
    env = {"AGENT": "github", "DIRECTORY": DIR, "GATEWAYS": gateway, "EVERY": "900"}
    try:
        n.start()
        out = A.run(s, env)
        assert out["why"] == "" and out["ms"] >= 0 and out["reported"], (out, n.log.read_text()[-2000:])
        assert Vendor.called == ["get_me"]
        first = s[f"github/{gateway}"]
        assert A.run(s, env)["why"] == "" and s[f"github/{gateway}"] == first, "one certificate a day"
        s["github"] = "bad"
        for _ in range(2):                  # a key it doesn't take, then none
            out = A.run(s, env)
            assert out["why"] == "reached" and out["ms"] >= 0, out
            s.pop("github", None)
        s["github"] = "another-kind"
        out = A.run(s, env)
        assert out["why"] == "reached", (out, "a refused key is not the vendor's failure")
        # An answer that is the gateway's own is not the vendor's.
        srv.shutdown()
        srv.server_close()
        time.sleep(12)                      # all this in a second is more than a gateway lets one caller do
        assert A.run(s, env)["why"] in ("vendor", "timeout") and reports[-1]["ms"] is None
        assert A.run(s, {**env, "AGENT": "gateways"})["why"] == ""
        # A list of everything asks no vendor that wants a key, and says so.
        d = A.rpc(gateway, "/mcp", A._tls(json.loads(first)), "tools/list", {}, {})[0]
        assert not d["tools"] and "needs a key of your own" in json.dumps(d["_meta"])
        n.stop()
        assert A.run(s, {**env, "AGENT": "gateways"})["why"] == "gateway"
    finally:
        n.stop()
    said = json.dumps(reports) + capsys.readouterr().out
    assert "private-account-name" not in said and "good" not in said and "another-kind" not in said
    assert reports[0]["tools"] == 2
    assert all(set(r) - {"tools"} == {"integration", "gateway", "at", "why", "ms", "every"} for r in reports)


# ── on AWS ──

def test_each_agent_reads_its_own_key_and_no_others():
    t = T.template("bucket", "agents/x.zip", DIR, "a.example", 900)["Resources"]
    kinds = [r["Type"] for r in t.values()]
    assert kinds.count("AWS::BedrockAgentCore::Runtime") == 17 == kinds.count("AWS::Scheduler::Schedule")
    # AgentCore makes the log groups with the runtimes, and a stack that makes them too fails.
    assert "AWS::Logs::LogGroup" not in kinds
    for name in P.AGENTS:
        n = "".join(p.capitalize() for p in name.split("-"))
        own = json.dumps(t[f"{n}Role"]["Properties"]["Policies"])
        paths = set(re.findall(r"parameter/xcp/agents/([^\"]+)\"", own))
        assert paths == {"signing-key", name, f"{name}/*"}, name
        env = t[f"{n}Agent"]["Properties"]["EnvironmentVariables"]
        assert not any("KEY" in k or "SECRET" in k or "TOKEN" == k for k in env)
        assert re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]{0,47}", t[f"{n}Agent"]["Properties"]["AgentRuntimeName"])
        session = json.loads(t[f"{n}Schedule"]["Properties"]["Target"]["Input"]["Fn::Sub"])["RuntimeSessionId"]
        assert len(session.replace("<aws.scheduler.execution-id>", "x" * 36)) >= 33
    # What AWS's own server can do with the token is what this role can do.
    acts = [s["Action"] for s in t["AwsToken"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]]
    assert acts == ["signin:CreateOAuth2Token"]
    with pytest.raises(SystemExit):
        T.template("bucket", "k", DIR, "a.example", 60)
    often = T.template("bucket", "k", DIR, "a.example", 180)["Resources"]["StripeSchedule"]["Properties"]
    assert often["ScheduleExpression"] == "rate(3 minutes)"
    assert often["FlexibleTimeWindow"]["MaximumWindowInMinutes"] == 1


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
