"""
test_purpose.py — signed purposes, and the three tiers of standing.

Each test drives the real gateway endpoint and asserts what it refused, because
the charter only lets a row move up on a test that proves the refusal.
"""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from eth_account import Account
from protocol import mandate as M
from trust import purpose as P
from trust import standing as S

KEY, OTHER = "0x" + "11" * 32, "0x" + "22" * 32
HUMAN = Account.from_key(KEY).address
SPONSOR = Account.from_key("0x" + "77" * 32)
JUDGES = ["0x" + d * 64 for d in "345"]
PANEL = [Account.from_key(k).address for k in JUDGES]
FP, FP2 = "0x" + "ab" * 32, "0x" + "cd" * 32


#: One value for the whole run: two gateways given "the same" record a second apart must agree.
EXPIRES = int(time.time()) + 3600


def record(**over):
    r = copy.deepcopy(P.TEMPLATE[0])
    r.update(agents=[FP], notAfter=EXPIRES, reviewAfterCalls=3,
             scopes=["mcp:tools/invoice.*", "mcp:tools/marketing.*",
                     "a2a:delegate/bob", "t2t:chain/a->b"])
    r.update(over)
    return r


class Clock:
    def __init__(self):
        self.t = time.time()

    def __call__(self):
        return self.t


def standing(rec=None, **kw):
    kw.setdefault("judges", PANEL)
    kw.setdefault("audience", "gw")
    kw.setdefault("reach", S.Reach(REACH))
    return S.Standing(P.Register.load([P.sign(rec or record(), KEY)], [HUMAN]), **kw)


def case(verdict, votes, clock=time.time, pid="invoice-triage", audience="gw",
         reason="reviewed", later=1):
    c = {"audience": audience, "agent": FP, "purpose": pid, "verdict": verdict,
         "reason": reason, "issuedAt": int(clock()) + later}
    for k in JUDGES[:votes]:
        c = S.vote(c, k)
    return c


GOOD, STRAY, UNLAWFUL = ("mcp:tools/invoice.read", "mcp:tools/payroll.read",
                         "mcp:tools/marketing.send")
PID = "invoice-triage"
LOW, MID, HIGH = "tool:s.low", "tool:s.unlisted", "tool:s.high"
REACH = {"tool:s.*": "hell", MID: "hearth", HIGH: "heaven", "tool:s.vault": "heaven",
         "agent:bob": "hearth", "agent:eve": "hell",
         "tool:a": "hearth", "tool:b": "hearth", "tool:z": "hell"}


@pytest.fixture
def gw(monkeypatch):
    from fastapi.testclient import TestClient
    import core.gateway.xcp_gateway as g
    monkeypatch.setattr(g, "_LIMITS", None)
    monkeypatch.setattr(g, "VERIFY_URL", "")
    monkeypatch.setattr(g, "POSTURE", "enforce")
    monkeypatch.setattr(g, "_POLICY", None)
    monkeypatch.setattr(g, "_ADMIN_TOKEN", "t")
    monkeypatch.setattr(g, "UPSTREAMS", {"s": "http://up/mcp"})
    monkeypatch.setattr(g, "_STANDING", standing(audience=g.GATEWAY_ID))
    monkeypatch.setattr(g, "MANDATE_SIGNERS", frozenset([SPONSOR.address.lower()]))
    monkeypatch.setattr(g, "MANDATES_SIGNED", True)
    seen = []

    class Up:
        async def post(self, url, json=None, headers=None):
            seen.append(headers)
            return type("R", (), {"content": b"{}", "status_code": 200})()
    monkeypatch.setattr(g, "_upstream_client", lambda: Up())
    g.registry.bind(7, FP), g.registry.bind(8, FP2)
    c = TestClient(g.app)

    def call(tool="invoice.read", pid="invoice-triage", agent=7, fp=FP,
             path="/v1/a2t/call", body=None, scopes=("*",)):
        h = {"XCP-Agent-Identity": f"{agent};8453;{fp}",
             "XCP-Mandate": json.dumps(M.sign(
                 SPONSOR.key.hex(), agent=fp, scope=list(scopes),
                 not_after=int(time.time()) + 60, mandate_id="m"))}
        if pid is not None:
            h["XCP-Purpose"] = pid
        return c.post(path, headers=h, json=body or {
            "server": "s", "tool": tool, "arguments": {}})
    call.client, call.seen, call.g = c, seen, g
    return call


def refused(r, text, code=403):
    assert r.status_code == code and text in r.json()["reason"], r.text


def told(gw):
    return json.loads(gw.seen[-1]["XCP-Agent-Background"])


# ── through the real gateway ──

def test_hearth_cites_who_is_behind_the_call(gw):
    assert gw().status_code == 200
    bg = told(gw)
    assert (bg["standing"], bg["organisation"], bg["jurisdiction"]) == (
        "hearth", "Example Ltd", "IE")
    assert bg["laws"] == ["GDPR Art. 5(1)(b)"] and bg["accountable"]


def test_work_with_no_fitting_purpose_runs_in_hell_instead_of_being_refused(gw):
    for kw in ({"pid": None}, {"tool": "payroll.read"}, {"pid": "invented"},
               {"agent": 8, "fp": FP2}):
        assert gw(**kw).status_code == 200, kw
        assert told(gw) == {"standing": "hell"}


@pytest.mark.parametrize("how", ["mandate", "policy", "firewall", "law"])
def test_one_conflict_in_hell_kills_and_spares_hearth(gw, monkeypatch, how):
    assert gw(pid=None).status_code == 200
    if how == "mandate":
        r = gw(pid=None, scopes=["mcp:tools/none"])
    elif how == "law":
        r = gw(pid=None, tool="marketing.send")
    elif how == "policy":
        from policy import parse_text, evaluate, Request
        with monkeypatch.context() as m:
            m.setattr(gw.g, "_POLICY", parse_text("* MAY mcp:tools/z [reversible]"))
            m.setattr(gw.g, "_policy_eval", evaluate, raising=False)
            m.setattr(gw.g, "_PReq", Request, raising=False)
            r = gw(pid=None)
    else:
        verdict = type("V", (), {"blocked": True, "reason": lambda s: "bad"})()
        with monkeypatch.context() as m:
            m.setattr(gw.g, "_SECURITY_OK", True)
            m.setattr(gw.g, "_guard", object())
            m.setattr(gw.g, "_infer_argspec", lambda a: a)
            m.setattr(gw.g, "_ArgFW", lambda spec: type(
                "F", (), {"check": lambda s, a: verdict})(), raising=False)
            r = gw(body={"server": "s", "tool": "x", "arguments": {"a": 1}}, pid=None)
    assert r.status_code in (400, 403)
    before = len(gw.seen)
    refused(gw(pid=None), "killed after a conflict")
    assert len(gw.seen) == before
    assert gw().status_code == 200 and told(gw)["standing"] == "hearth"
    assert gw(agent=8, fp=FP2).status_code == 200


@pytest.mark.parametrize("path,good,bad", [
    ("/v1/a2a/delegate", {"peerDid": "bob"}, {"peerDid": "eve"}),
    ("/v1/t2t/pipe", {"src": "a", "dst": "b"}, {"src": "a", "dst": "z"}),
])
def test_delegation_and_tool_chains_have_standing_too(gw, path, good, bad):
    assert gw(path=path, body=good).status_code == 200
    assert gw(path=path, body=bad, scopes=["none"]).status_code == 403
    refused(gw(path=path, body=bad), "killed after a conflict")
    assert gw(path=path, body=good).status_code == 200


def test_a_relayed_call_takes_its_standing_from_this_node(gw, monkeypatch):
    import federation.delegation as D
    from types import SimpleNamespace as NS
    fresh = lambda d: D.DelegationTicket(               # noqa: E731
        origin_domain="o", origin_node="0x1", agent_id=7, chain_id=1, footprint=FP,
        expires_at=int(time.time()) + 60, nonce=os.urandom(8).hex(), scope=d["scope"])
    monkeypatch.setattr(D.DelegationTicket, "from_dict", staticmethod(fresh))
    monkeypatch.setattr(D, "admit", lambda *a, **k: NS(
        admitted=True, problems=[], effective_tier="A1xH1"))
    for k, v in {"TOOL_RELAY": True, "_FED": NS(peers={}), "_CLUSTER": None,
                 "_NODE_RECORD": NS(node_id="0x2"),
                 "_fed_limit": lambda *a: None}.items():
        monkeypatch.setattr(gw.g, k, v, raising=False)
    body = {"ticket": {"scope": "mcp:tools/invoice.read"},
            "task": {"server": "s", "tool": "invoice.read"}}
    assert gw(path="/v1/tool/relay", body=body).status_code == 200
    assert told(gw)["standing"] == "hearth"
    assert gw(path="/v1/tool/relay", body=body, pid=None).status_code == 200
    assert told(gw)["standing"] == "hell"


def test_a_mandate_nobody_trusted_signed_leaves_every_call_in_hell(gw, monkeypatch):
    monkeypatch.setattr(gw.g, "MANDATES_SIGNED", False)
    monkeypatch.setattr(gw.g, "MANDATE_SIGNERS", frozenset())
    r = gw(body={"server": "s", "tool": "unlisted"})
    assert r.status_code == 403
    assert gw().status_code == 200 and "XCP-Agent-Background" in gw.seen[-1]
    assert told(gw)["standing"] == "hell"
    refused(gw(path="/v1/a2a/delegate", body={"peerDid": "bob"}), "not signed by anyone")


def test_observe_posture_does_not_open_hearth_to_a_forged_mandate(gw, monkeypatch):
    monkeypatch.setattr(gw.g, "POSTURE", "observe")
    monkeypatch.setattr(gw.g, "MANDATE_SIGNERS", frozenset(["0x" + "9" * 40]))
    refused(gw(path="/v1/a2a/delegate", body={"peerDid": "bob"}), "not signed by anyone")


def test_the_gateway_applies_reach_to_every_path(gw):
    assert gw(tool="vault", pid=None).status_code == 403
    refused(gw(tool="invoice.read", pid=None,
               body={"server": "s", "tool": "unlisted"}), "above the reach of hell")
    refused(gw(path="/v1/a2a/delegate", body={"peerDid": "bob"}, pid=None),
            "agent:bob stands in hearth")
    assert gw(path="/v1/a2a/delegate", body={"peerDid": "eve"}, pid=None).status_code == 200
    refused(gw(path="/v1/t2t/pipe", body={"src": "a", "dst": "z"}, pid=None),
            "tool:a stands in hearth")
    assert gw(pid=None).status_code == 200, "none of that was a conflict"


def test_a_suspension_stops_the_work_even_if_the_agent_drops_the_purpose(gw):
    url, body = "/admin/purpose/suspend", {"purpose": PID, "reason": "3% misfiled"}
    assert gw.client.post(url, json=body).status_code == 401
    assert gw().status_code == 200
    auth = {"authorization": "Bearer t"}
    assert gw.client.post(url, json={**body, "reason": ""}, headers=auth).status_code == 400
    assert gw.client.post(url, json={**body, "purpose": "x"}, headers=auth).status_code == 404
    assert gw.client.post(url, json=body, headers=auth).json()["suspended"]
    refused(gw(), "3% misfiled")
    refused(gw(pid=None), "3% misfiled")


def test_judgment_and_report_endpoints(gw, monkeypatch):
    aud = gw.g.GATEWAY_ID
    post = lambda c: gw.client.post("/v1/standing/judge", json=c)
    assert post(case("heaven", 2, audience=aud)).status_code == 403
    assert post(case("heaven", 3, audience=aud)).json() == {"applied": "heaven"}
    # The vote alone is not enough: this caller has proved nothing.
    assert gw().status_code == 200 and told(gw)["standing"] == "hearth"
    # Nor can an unproven caller cost the workflow what the judges gave it.
    assert gw(scopes=["mcp:tools/none"]).status_code == 403
    monkeypatch.setattr(gw.g.Ctx, "proven", True)
    assert gw().status_code == 200 and told(gw)["standing"] == "heaven"
    # Heaven is not permission: the mandate still refuses, and standing is lost.
    assert gw(scopes=["mcp:tools/none"]).status_code == 403
    assert gw().status_code == 200 and told(gw)["standing"] == "hearth"
    assert gw.client.get("/admin/standing").status_code == 401
    rep = gw.client.get("/admin/standing", headers={"authorization": "Bearer t"}).json()
    assert rep["workflows"][0]["tier"] == "hearth"
    assert len(rep["workflows"][0]["conflicts"]) == 2


def test_without_a_register_nothing_changes(gw, monkeypatch):
    monkeypatch.setattr(gw.g, "_STANDING", None)
    assert gw(pid=None, scopes=["mcp:tools/none"]).status_code == 403
    assert gw(pid=None).status_code == 200
    assert "XCP-Agent-Background" not in gw.seen[0]


# ── the tiers themselves ──

def test_each_tier_serves_its_own_and_below_and_never_above():
    c = Clock()
    s = standing(clock=c)
    can = lambda pid, scope: [not s.admit(FP, pid, scope, [t]).refusal
                              for t in (LOW, MID, HIGH)]
    assert can("", STRAY) == [True, False, False]
    assert can(PID, GOOD) == [True, True, False]
    s.judge(case("heaven", 3, c))
    assert can(PID, GOOD) == [True, True, True]


def test_reaching_too_high_is_refused_without_being_a_conflict():
    s = standing()
    assert "above the reach of hell" in s.admit(FP, "", STRAY, [HIGH]).refusal
    assert not s.admit(FP, "", STRAY, [LOW]).refusal


def test_no_tier_has_a_speed_limit_of_its_own():
    s = standing(record(reviewAfterCalls=1000))
    assert not any(s.admit(FP, p, x, [LOW]).refusal
                   for p, x in ((PID, GOOD), ("", STRAY)) for _ in range(500))


def test_a_tool_chain_may_flow_down_but_not_up():
    c = Clock()
    s = standing(clock=c)
    s.judge(case("heaven", 3, c))
    assert not s.admit(FP, PID, GOOD, [HIGH, LOW]).refusal
    assert not s.admit(FP, PID, GOOD, [MID, MID]).refusal
    assert "may not serve" in s.admit(FP, PID, GOOD, [LOW, HIGH]).refusal


def test_targets_nobody_placed_are_hearth_and_the_closest_entry_wins():
    assert S.Reach().tier_of("tool:x.y") is S.Tier.HEARTH
    r = S.Reach({"tool:*": "hell", "tool:s.*": "hearth", "tool:s.v": "heaven",
                 "tool:s.v*": "hell"})
    assert [r.tier_of(t).value for t in
            ("tool:q.q", "tool:s.a", "tool:s.v", "tool:s.vx", "agent:a")] == [
            "hell", "hearth", "heaven", "hell", "hearth"]
    for bad in ({"s.v": "hell"}, {"tool:*.v": "hell"}, {"tool:s": "limbo"}, ["x"]):
        with pytest.raises(S.StandingError):
            S.Reach(bad)


def test_a_law_binds_every_tier_and_cannot_be_dodged():
    c = Clock()
    for grant in (False, True):
        s = standing(clock=c)
        if grant:
            s.judge(case("heaven", 3, c))
        assert "GDPR" in s.admit(FP, PID, UNLAWFUL, [LOW]).refusal
        assert s.tier_of(FP, PID, GOOD)[0] is S.Tier.HEARTH
    assert "GDPR" in s.admit(FP, "", UNLAWFUL, [LOW]).refusal
    assert "killed" in s.admit(FP, "", STRAY, [LOW]).refusal


def test_overdue_and_expired_purposes_fall_to_hell():
    c = Clock()
    s = standing(clock=c)
    tiers = [s.admit(FP, PID, GOOD, [LOW]).tier.value for _ in range(4)]
    assert tiers == ["hearth"] * 3 + ["hell"]
    s = standing(clock=c)
    s.judge(case("heaven", 3, c))
    c.t += 7200
    assert s.admit(FP, PID, GOOD, [LOW]).tier is S.Tier.HELL


def test_hearth_is_downgraded_only_by_consensus_and_restored_the_same_way():
    c = Clock()
    s = standing(clock=c)
    for _ in range(10):
        assert s.conflict(FP, PID, GOOD, "policy") == "recorded for the judges"
    assert s.tier_of(FP, PID, GOOD)[0] is S.Tier.HEARTH
    with pytest.raises(S.StandingError, match="needs 2 of 3"):
        s.judge(case("hell", 1, c))
    s.judge(case("hell", 2, c))
    assert s.tier_of(FP, PID, GOOD)[0] is S.Tier.HELL
    c.t += 5
    with pytest.raises(S.StandingError, match="from hearth"):
        s.judge(case("heaven", 3, c))
    s.judge(case("hearth", 2, c))
    assert s.tier_of(FP, PID, GOOD)[0] is S.Tier.HEARTH


def test_old_foreign_forged_and_repeated_votes_do_not_count():
    c = Clock()
    s = standing(clock=c)
    grant = case("heaven", 3, c)
    s.judge(grant)
    c.t += 5
    assert s.conflict(FP, PID, GOOD, "mandate") == "heaven -> hearth"
    with pytest.raises(S.StandingError, match="older"):
        s.judge(grant)
    one = case("hell", 1, c)
    for bad, why in (
            ({**one, "signatures": one["signatures"] * 3}, "1 signed"),
            ({**case("hell", 3, c), "reason": "edited"}, "0 signed"),
            (S.vote(one, OTHER), "1 signed"),
            (case("hell", 3, c, audience="other"), "another gateway"),
            (case("hell", 3, c, later=-8 * 86400), "out of date"),
            (case("hell", 3, c, later=3600), "out of date"),
            (case("hell", 3, c, pid="nope"), "no such workflow"),
            ({"verdict": "heaven"}, "malformed")):
        with pytest.raises(S.StandingError, match=why):
            s.judge(bad)


def test_heaven_is_bound_to_the_exact_record_and_state_survives_restart(tmp_path):
    f, rec, c = str(tmp_path / "s.json"), record(), Clock()
    s = standing(rec, path=f, clock=c)
    s.judge(case("heaven", 3, c))
    s.conflict(FP2, "", STRAY, "mandate")
    again = standing(rec, path=f, clock=c)
    assert again.tier_of(FP, PID, GOOD)[0] is S.Tier.HEAVEN
    assert "killed" in again.admit(FP2, "", STRAY, [LOW]).refusal
    edited = standing({**rec, "statement": "Something else."}, path=f, clock=c)
    assert edited.tier_of(FP, PID, GOOD)[0] is S.Tier.HEARTH
    s.suspend(PID, "stop")
    assert "stop" in standing(rec, path=f).admit(FP, PID, GOOD, [LOW]).refusal
    open(f, "w").write("{")
    with pytest.raises(S.StandingError, match="unreadable"):
        standing(rec, path=f)


def test_a_kill_is_lifted_only_by_consensus():
    c = Clock()
    s = standing(clock=c)
    s.conflict(FP, "", STRAY, "mandate")
    c.t += 5
    with pytest.raises(S.StandingError, match="needs 2"):
        s.judge(case("release", 1, c, pid=""))
    s.judge(case("release", 2, c, pid=""))
    assert not s.admit(FP, "", STRAY, [LOW]).refusal


def test_a_panel_must_be_independent_and_a_real_consensus():
    with pytest.raises(S.StandingError, match="at least 3"):
        standing(judges=PANEL[:2])
    with pytest.raises(S.StandingError, match="may not judge"):
        standing(judges=[*PANEL, HUMAN])
    with pytest.raises(S.StandingError, match="no judges"):
        standing(judges=[]).judge(case("heaven", 3))


def test_judges_vote_from_the_command_line(tmp_path, monkeypatch):
    f, s = tmp_path / "case.json", standing()
    s._s["changed"].clear()
    for i, k in enumerate(JUDGES):
        monkeypatch.setenv("XCP_JUDGE_KEY", k)
        extra = [] if i else ["--audience", "gw", "--agent", FP, "--purpose", PID,
                              "--verdict", "heaven", "--reason", "clean"]
        assert S.main(["vote", str(f), *extra]) == 0
    assert s.judge(json.loads(f.read_text())) == "heaven"


# ── the record ──

def test_only_a_trusted_signature_over_the_exact_record_loads():
    good = P.sign(record(), KEY)
    P.Register.load([good], [HUMAN])
    edited = copy.deepcopy(good)
    edited["background"]["laws"][0]["forbids"] = []
    for bad in (edited, record(), P.sign(record(), OTHER)):
        with pytest.raises(P.PurposeError, match="trusted signer"):
            P.Register.load([bad], [HUMAN])
    with pytest.raises(P.PurposeError, match="no trusted signer"):
        P.Register.load([good], [""])


def test_expired_purposes_are_refused():
    r = P.sign(record(), KEY)
    reg = P.Register.load([r], [HUMAN])
    assert "expired" in reg.check(r["id"], FP, "mcp:tools/invoice.read",
                                  now=r["notAfter"])


@pytest.mark.parametrize("change,needle", [
    ({"scopes": ["*"]}, "not a purpose"),
    ({"notAfter": int(time.time()) + 91 * 86400}, "90 days"),
    ({"reviewAfterCalls": 0}, "reviewAfterCalls"),
    ({"metrics": [{"name": "clicks"}]}, "standsFor"),
    ({"background": {"organisation": "X"}}, "background"),
    ({"beneficiaries": []}, "beneficiaries"),
    ({"scope": ["x"]}, "unknown field"),
])
def test_incomplete_records_are_refused(change, needle):
    assert any(needle in p for p in P.problems(record(**change)))


def test_a_purpose_must_cite_a_law():
    r = record()
    r["background"]["laws"] = []
    assert any("governing law" in p for p in P.problems(r))


def test_the_gateway_refuses_to_start_on_a_bad_register(tmp_path):
    f = tmp_path / "p.json"
    env = {**os.environ, "XCP_PURPOSES": str(f), "XCP_PURPOSE_SIGNERS": HUMAN}
    run = lambda: subprocess.run([sys.executable, "-c",
                                  "import core.gateway.xcp_gateway"],
                                 cwd=ROOT, env=env, capture_output=True, text=True)
    f.write_text(json.dumps([record()]))
    bad = run()
    assert bad.returncode and "Refusing to start" in bad.stderr
    f.write_text(json.dumps([P.sign(record(), KEY)]))
    assert run().returncode == 0
    env["XCP_UPSTREAMS"] = '{"a.b": "http://x"}'
    assert "may not contain" in run().stderr
    env["XCP_UPSTREAMS"], env["XCP_REACH"] = "{}", str(tmp_path / "missing.json")
    assert "Refusing to start" in run().stderr


def test_the_command_line_round_trip(tmp_path, capsys, monkeypatch):
    f = tmp_path / "p.json"
    P.main(["template"])
    f.write_text(capsys.readouterr().out)
    monkeypatch.setenv("XCP_PURPOSE_KEY", KEY)
    assert P.main(["check", str(f), "--signer", HUMAN]) == 1
    assert P.main(["sign", str(f)]) == 0
    assert P.main(["check", str(f), "--signer", HUMAN]) == 0


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
