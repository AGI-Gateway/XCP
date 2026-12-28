"""
test_brakes.py — approvals, running budgets, safe retries and the loop breaker.

An agent is a loop with a tool. These tests try what one does by accident (retry,
repeat, race itself) and what one might do on purpose (hide an amount, reuse an
approval, borrow another agent's).
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from eth_account import Account
from fastapi.testclient import TestClient

import policy
from protocol import mandate as M
from trust import brakes as B

SPONSOR, HUMAN, ROGUE = ("0x" + d * 64 for d in "123")
addr = lambda k: Account.from_key(k).address.lower()
A, Z = "0x" + "ab" * 32, "0x" + "cd" * 32


class Clock:
    def __init__(self):
        self.t = float(int(time.time()))

    def __call__(self):
        return self.t


def call(n=0, key="", amount=0, limit=100, agent=A, **k):
    charges = (B.Charge("acct", amount, "USD", limit, "the daily total"),) if amount else ()
    return B.Call(agent=agent, scope="s", target="t", arguments={"n": n}, key=key,
                  charges=charges, **k)


def run(b, c, **k):
    cid = b.start(c)
    assert isinstance(cid, str), cid
    b.finish(cid, c, **{"status": 200, "body": b'{"ok":1}', **k})


# ── budgets ──

def test_a_budget_is_a_running_total_per_agent_over_a_day():
    c = Clock()
    b = B.Brakes(clock=c)
    run(b, call(1, amount=60))
    r = b.start(call(2, amount=41))
    assert r.status == 403 and "60 is spent" in r.reason
    run(b, call(3, amount=40))
    assert b.start(call(4, amount=1)).status == 403
    run(b, call(5, amount=100, agent=Z))
    c.t += 86401
    run(b, call(6, amount=100))


def test_only_a_call_that_never_left_is_given_back():
    b = B.Brakes()
    for kw, left in (({"sent": False}, 0), ({"known": False}, 60)):
        c = call(1, key=str(left), amount=60)
        cid = b.start(c)
        b.finish(cid, c, status=502, **kw)
        assert sum(r["amount"] for r in b.report()["spentLast24h"]) == left


def test_racing_requests_cannot_overspend_or_share_an_approval(tmp_path):
    """Two processes' worth of connections on one file, forty calls at once."""
    db = str(tmp_path / "b.db")
    pair = [B.Brakes(path=db, approvers=[addr(HUMAN)], loop=(0, 60)) for _ in "ab"]
    with ThreadPoolExecutor(16) as pool:
        got = list(pool.map(lambda i: pair[i % 2].start(call(i, amount=10)), range(40)))
    assert sum(isinstance(x, str) for x in got) == 10

    want = call("once", needs_approval=True)
    ask = pair[0].approval(A, "s", "t", want.arguments)
    pair[1].decide(B.sign_approval(pair[1].waiting()[0], "approve", HUMAN))
    assert ask["state"] == "pending"
    with ThreadPoolExecutor(16) as pool:
        got = list(pool.map(lambda i: pair[i % 2].start(want), range(20)))
    assert sum(isinstance(x, str) for x in got) == 1

    same = call("k", key="k1")
    with ThreadPoolExecutor(16) as pool:
        got = list(pool.map(lambda i: pair[i % 2].start(same), range(20)))
    assert sum(isinstance(x, str) for x in got) == 1


def test_state_survives_a_restart_and_is_private(tmp_path):
    db = tmp_path / "b.db"
    b = B.Brakes(path=str(db))
    run(b, call(1, key="k", amount=60))
    cid = b.start(call(2, key="crashed"))
    assert isinstance(cid, str)
    assert stat.S_IMODE(db.stat().st_mode) == 0o600
    b = B.Brakes(path=str(db))
    assert b.start(call(3, amount=41)).status == 403
    assert b.replay(call(1, key="k")).body == b'{"ok":1}'
    assert "outcome is unknown" in b.replay(call(2, key="crashed")).reason


# ── retries ──

def test_a_key_runs_once_and_only_for_the_same_call():
    c = Clock()
    b = B.Brakes(clock=c)
    run(b, call(1, key="k"))
    again = b.start(call(1, key="k"))
    assert isinstance(again, B.Replay) and again.body == b'{"ok":1}'
    assert b.start(call(2, key="k")).status == 422
    assert isinstance(b.start(call(1, key="k", agent=Z)), str), "keys are per agent"
    assert b.replay(call(1)) is None
    for bad in ("x" * 201, "a\nb"):
        assert b.replay(call(1, key=bad)).status == 400
    big = call(9, key="big")
    run(b, big, body=b"x" * (B.MAX_ANSWER + 1))
    assert "too large" in b.replay(big).reason
    c.t += 86401
    assert b.replay(call(1, key="k")) is None


# ── loops ──

def test_the_same_call_over_and_over_is_paused():
    c = Clock()
    b = B.Brakes(clock=c, loop=(5, 60))
    for _ in range(5):
        run(b, call(1))
    r = b.start(call(1))
    assert r.status == 429 and "loop" in r.reason and r.retry_after > 0
    run(b, call(2))
    run(b, call(1, agent=Z))
    c.t += 61
    run(b, call(1))


@pytest.mark.parametrize("how", [
    {"status": 500}, {"status": 200, "body": b'{"error":{"code":-1}}'},
    {"status": 200, "body": b'{"result":{"isError":true}}'}, {"known": False}])
def test_failure_after_failure_is_paused_even_when_the_arguments_change(how):
    c = Clock()
    b = B.Brakes(clock=c, failures=3)
    for i in range(3):
        run(b, call(i), **how)
    assert "failed 3 times" in b.start(call(99)).reason
    c.t += 61
    run(b, call(100), **how)
    assert b.start(call(101)).status == 429, "one try, then paused again"
    c.t += 61
    run(b, call(102))
    run(b, call(103))


def test_loop_setting():
    assert B.loop_from("") == (20, 60) and B.loop_from("0") == (0, 60)
    for bad in ("1,60", "5", "5,0", "x,y", "-3,60"):
        with pytest.raises(B.BrakeError):
            B.loop_from(bad)


# ── approvals ──

def test_only_an_approvers_signature_over_this_request_counts():
    c = Clock()
    b = B.Brakes(clock=c, audience="gw", approvers=[addr(HUMAN)])
    first = b.approval(A, "s", "t", {"pay": 5})
    assert b.approval(A, "s", "t", {"pay": 5}) == first, "asking again files nothing"
    b.approval(A, "s", "t", {"pay": 5000})
    small, large = sorted(b.waiting(), key=lambda r: r["arguments"]["pay"])
    ok = B.sign_approval(small, "approve", HUMAN)
    for bad in (B.sign_approval(small, "approve", ROGUE),
                {**ok, "id": large["id"]},                     # moved to another call
                {**B.sign_approval(small, "refuse", HUMAN), "verdict": "approve"},
                B.sign_approval({**small, "arguments": {"pay": 9}}, "approve", HUMAN),
                B.sign_approval({**small, "audience": "gw2"}, "approve", HUMAN),
                {**ok, "id": "ap-none"}, {**ok, "signature": "0x"}, {}, None):
        with pytest.raises(B.BrakeError):
            b.decide(bad)
    assert b.decide(ok) == "approved"
    with pytest.raises(B.BrakeError):
        b.decide(ok)
    assert b.approval(Z, "s", "t", {"pay": 5})["state"] == "pending", "not transferable"
    b.decide(B.sign_approval(large, "refuse", HUMAN))
    assert b.approval(A, "s", "t", {"pay": 5000})["state"] == "refused"
    c.t += 86401
    assert b.approval(A, "s", "t", {"pay": 5})["state"] == "pending", "it lapses"


def test_an_agent_cannot_bury_the_approvers():
    b = B.Brakes(approvers=[addr(HUMAN)])
    for i in range(B.PENDING_PER_AGENT):
        b.approval(A, "s", "t", i)
    with pytest.raises(B.BrakeError, match="too many"):
        b.approval(A, "s", "t", "more")
    b.approval(Z, "s", "t", 1)
    with pytest.raises(B.BrakeError, match="too long"):
        b.approval(Z, "s", "t", "x" * B.MAX_ARGUMENTS)


# ── the policy language ──

def ask(text, args=None, **k):
    args = args or {}
    return policy.evaluate(policy.parse_text(text), policy.Request(
        subject="7", action="pay", tier="A2xH2", arguments=args,
        amount_minor=args.get("amount_minor"), currency=args.get("currency", ""), **k))


def test_a_limited_rule_needs_an_amount_it_can_trust():
    rule = "* MAY pay up to 100 USD"
    assert ask(rule, {"amount_minor": 100, "currency": "USD"}).allowed
    for args in ({}, {"value": 9}, {"amount_minor": 5}, {"amount_minor": 101, "currency": "USD"},
                 {"amount_minor": -5, "currency": "USD"}, {"amount_minor": True, "currency": "USD"},
                 {"amount_minor": "5", "currency": "USD"}, {"amount_minor": 5, "currency": "EUR"}):
        assert not ask(rule, args).allowed, args
    # The tool charges by total_cents, so a decoy amount_minor changes nothing.
    named = "* MAY pay up to 100 USD in total_cents"
    assert ask(named, {"total_cents": 100}).allowed
    assert not ask(named, {"total_cents": 101, "amount_minor": 1, "currency": "USD"}).allowed
    assert not ask(named, {"amount_minor": 1, "currency": "USD"}).allowed


def test_what_a_person_must_approve():
    assert ask("* MAY pay [recoverable]").allowed
    assert ask("* MAY pay [costly] undo refund").allowed
    for rule in ("* MAY pay [costly]", "* MAY pay [irreversible]",
                 "* MAY pay [irreversible] undo refund", "* MUST pay"):
        assert ask(rule).effect == "require_approval", rule
        assert ask(rule, human_approved=True).allowed, rule
    p = policy.Policy.from_dict({"rules": [
        {"id": "a", "action": "pay", "effect": "require_approval"}]})
    assert policy.evaluate(p, policy.Request("7", "pay", tier="A2xH2")).effect == \
        "require_approval"


def test_policies_round_trip_and_old_digests_hold():
    line = ("* MAY pay up to 100 USD in total_cents and 500 per day [costly] undo refund")
    p = policy.parse_text(line)
    assert (p.rules[0].max_total_minor, p.rules[0].undo) == (500, "refund")
    assert policy.parse_text(policy.explain(p)).rules[0].amount_field == "total_cents"
    assert policy.parse_text("* MAY pay up to 9 USD and 5 per day").validate()
    old = policy.parse_text("* MAY pay up to 100 USD [recoverable]").rules[0].to_dict()
    assert not {"max_total_minor", "amount_field", "undo"} & set(old)


# ── through the gateway ──

@pytest.fixture
def gw(monkeypatch):
    import core.gateway.xcp_gateway as g
    for k, v in {"_LIMITS": None, "VERIFY_URL": "", "POSTURE": "enforce", "_STANDING": None,
                 "_ADMIN_TOKEN": "adm", "MANDATE_SIGNERS": frozenset({addr(SPONSOR)}),
                 "registry": g.LocalRegistry(), "UPSTREAMS": {"s": "http://up/mcp"},
                 "_policy_eval": policy.evaluate, "_PReq": policy.Request,
                 "_BRAKES": B.Brakes(audience="gw", approvers=[addr(HUMAN)]),
                 "_POLICY": None}.items():
        monkeypatch.setattr(g, k, v, raising=False)
    for fp in (A, Z):
        g.registry.bind(7, fp, tier="A2xH2")

    class Up:
        sent, headers, result = [], [], (200, b'{"result":{}}')

        async def post(self, url, json=None, headers=None):
            if json["method"] != "tools/call":      # being asked what it speaks
                return type("R", (), {"content": b"{}", "status_code": 404})()
            Up.sent.append(json["params"])
            Up.headers.append(headers)
            if isinstance(Up.result, Exception):
                raise Up.result
            return type("R", (), {"content": Up.result[1], "status_code": Up.result[0]})()
    monkeypatch.setattr(g, "_upstream_client", lambda: Up())
    c = TestClient(g.app)
    c.mod, c.up = g, Up
    c.policy = lambda *r: monkeypatch.setattr(g, "_POLICY", policy.parse_text("\n".join(r)))

    def go(args=None, tool="pay", fp=A, path="/v1/a2t/call", body=None, scope="*", **h):
        m = M.sign(SPONSOR, agent=fp, scope=[scope], not_after=int(time.time()) + 60,
                   mandate_id="m")
        return c.post(path, json=body or {"server": "s", "tool": tool,
                                          "arguments": args or {}},
                      headers={"XCP-Agent-Identity": f"7;8453;{fp}",
                               "XCP-Mandate": json.dumps(m),
                               **{k.replace("_", "-"): v for k, v in h.items()}})
    c.go = go
    return c


USD = lambda n: {"amount_minor": n, "currency": "USD"}
ADMIN = {"authorization": "Bearer adm"}


def test_the_same_payment_sent_twice_happens_once(gw):
    gw.up.result = (200, b'{"result":{"paid":1}}')
    one, two = (gw.go(USD(5), Idempotency_Key="k1") for _ in "ab")
    assert one.content == two.content and len(gw.up.sent) == 1
    assert two.headers["idempotent-replayed"] == "true"
    assert gw.go(USD(6), Idempotency_Key="k1").status_code == 422
    # The tool is given a key too, and not one another agent could collide with.
    gw.go(USD(5), fp=Z, Idempotency_Key="k1")
    keys = [h["Idempotency-Key"] for h in gw.up.headers]
    assert len(set(keys)) == 2 and "k1" not in keys
    assert gw.go(USD(5), scope="mcp:tools/other", Idempotency_Key="k1").status_code == 403, \
        "a replay still needs a mandate"


def test_a_lost_answer_is_not_retried_and_a_failed_connection_is(gw):
    gw.up.result = httpx.ReadTimeout("slow")
    assert gw.go(USD(5), Idempotency_Key="a").status_code == 502
    gw.up.result = (200, b"{}")
    r = gw.go(USD(5), Idempotency_Key="a")
    assert r.status_code == 409 and "check what happened" in r.json()["reason"]
    gw.up.result = httpx.ConnectError("down")
    assert gw.go(USD(5), Idempotency_Key="b").status_code == 502
    gw.up.result = (200, b"{}")
    assert gw.go(USD(5), Idempotency_Key="b").status_code == 200


def test_daily_total_and_hidden_amounts(gw):
    gw.policy("* MAY mcp:tools/pay up to 100 USD and 250 per day [recoverable]")
    assert [gw.go(USD(100)).status_code for _ in range(3)] == [200, 200, 403]
    assert gw.go(USD(50)).status_code == 200
    sent = len(gw.up.sent)
    for args in ({}, {"value": 999999}, {**USD(1), "amountMinor": 90}, USD(0) | {"currency": ""}):
        assert gw.go(args).status_code == 403, args
    assert len(gw.up.sent) == sent
    spent = gw.get("/admin/brakes", headers=ADMIN).json()["spentLast24h"]
    assert spent[0]["amount"] == 250


def test_the_tier_ceilings_are_added_up_even_without_a_policy(gw):
    reg = gw.mod.registry
    reg.bind(7, A, tier="A1xH0")                       # published ceiling: 2,000
    assert [gw.go(USD(1500)).status_code, gw.go(USD(501)).status_code,
            gw.go(USD(500)).status_code] == [200, 403, 200]
    assert gw.go({"amount_minor": "5"}).status_code == 403
    assert gw.go({"q": "no money here"}).status_code == 200
    reg.bind(7, Z, tier="A0xH0")
    assert "may not spend" in gw.go(USD(1), fp=Z).json()["reason"]


def test_a_call_waits_for_a_person_and_then_runs_once(gw, tmp_path, monkeypatch, capsys):
    gw.policy("* MAY mcp:tools/pay [irreversible]")
    r = gw.go(USD(5))
    assert r.status_code == 403 and r.json()["approval"]["state"] == "pending"
    assert gw.up.sent == [] and gw.get("/admin/approvals").status_code == 401
    listing = gw.get("/admin/approvals", headers=ADMIN)
    req = listing.json()["waiting"][0]
    assert (req["target"], req["arguments"]) == ("tool:s.pay", USD(5))

    # The approver's own command, reading the real listing.
    f = tmp_path / "waiting.json"
    f.write_text(listing.text)
    monkeypatch.setenv("XCP_APPROVER_KEY", ROGUE)
    assert B.main(["sign", str(f), req["id"], "approve"]) == 0
    assert gw.post("/v1/approvals", content=capsys.readouterr().out).status_code == 403
    monkeypatch.setenv("XCP_APPROVER_KEY", HUMAN)
    B.main(["sign", str(f), req["id"], "approve"])
    out = capsys.readouterr()
    assert '"amount_minor": 5' in out.err, "the approver is shown what they sign"
    assert gw.post("/v1/approvals", content=out.out).json() == {"state": "approved"}

    assert gw.go(USD(6)).status_code == 403, "approved for 5, not 6"
    assert gw.go(USD(5), fp=Z).status_code == 403, "and not for another agent"
    # A connection that failed does not use up the person's yes.
    gw.up.result = httpx.ConnectError("down")
    assert gw.go(USD(5)).status_code == 502
    gw.up.result = (200, b"{}")
    assert gw.go(USD(5)).status_code == 200
    r = gw.go(USD(5))
    assert r.status_code == 403 and r.json()["approval"]["state"] == "pending"
    assert gw.get("/admin/brakes", headers=ADMIN).json()["calls"][0]["approval"] == req["id"]


def test_without_approvers_nothing_irreversible_happens(gw, monkeypatch):
    monkeypatch.setattr(gw.mod, "_BRAKES", B.Brakes())
    gw.policy("* MAY mcp:tools/pay [irreversible]")
    r = gw.go(USD(5))
    assert r.status_code == 403 and "no approvers" in r.json()["reason"]


def test_waiting_is_not_a_conflict_but_breaking_policy_is(gw, monkeypatch):
    seen = []
    monkeypatch.setattr(gw.mod, "_conflict", lambda *a: seen.append(a[-1]))
    gw.policy("* MAY mcp:tools/pay [irreversible]")
    gw.go(USD(5))
    assert seen == []
    gw.go(tool="other")
    assert seen == ["policy denied this action"]


def test_delegations_and_tool_chains_have_brakes_too(gw):
    gw.policy("* MUST a2a:delegate/bob", "* MUST t2t:chain/a->b")
    for path, body in (("/v1/a2a/delegate", {"peerDid": "bob", "task": {"n": 1}}),
                       ("/v1/t2t/pipe", {"src": "a", "dst": "b", "payload": {"n": 1}})):
        assert "approval" in gw.go(path=path, body=body).json(), path
        req = gw.get("/admin/approvals", headers=ADMIN).json()["waiting"][0]
        gw.post("/v1/approvals", json=B.sign_approval(req, "approve", HUMAN))
        if "peerDid" in body:
            elsewhere = {**body, "destination": "evil.example"}
            assert gw.go(path=path, body=elsewhere).status_code == 403
            for r in gw.get("/admin/approvals", headers=ADMIN).json()["waiting"]:
                gw.post("/v1/approvals", json=B.sign_approval(r, "refuse", HUMAN))
        assert gw.go(path=path, body=body, Idempotency_Key=path).status_code == 200
        r = gw.go(path=path, body=body, Idempotency_Key=path)
        assert r.headers["idempotent-replayed"] == "true", "no second approval needed"


def test_a_call_relayed_for_a_peer_has_brakes_too(gw, monkeypatch):
    import federation.delegation as D
    from types import SimpleNamespace as NS
    fresh = lambda d: D.DelegationTicket(               # noqa: E731
        origin_domain="o", origin_node="0x1", agent_id=7, chain_id=1, footprint=A,
        expires_at=int(time.time()) + 60, nonce=os.urandom(8).hex(), scope=d["scope"])
    monkeypatch.setattr(D.DelegationTicket, "from_dict", staticmethod(fresh))
    monkeypatch.setattr(D, "admit", lambda *a, **k: NS(
        admitted=True, problems=[], effective_tier="A2xH2"))
    for k, v in {"TOOL_RELAY": True, "_FED": NS(peers={}), "_CLUSTER": None,
                 "_NODE_RECORD": NS(node_id="0x2"), "_fed_limit": lambda *a: None}.items():
        monkeypatch.setattr(gw.mod, k, v, raising=False)
    gw.policy("* MAY mcp:tools/pay up to 100 USD and 150 per day",
              "* MAY mcp:tools/wipe [irreversible]")
    relay = lambda tool, args, **h: gw.post("/v1/tool/relay", headers=h, json={
        "ticket": {"scope": f"mcp:tools/{tool}"}, "task": {"server": "s", "tool": tool, "arguments": args}})
    key = {"Idempotency-Key": "k"}
    assert relay("pay", USD(100), **key).status_code == 200
    assert relay("pay", USD(100), **key).headers["idempotent-replayed"] == "true"
    assert "daily total" in relay("pay", USD(99)).json()["reason"]
    assert "approval" in relay("wipe", {}).json()
    assert len(gw.up.sent) == 1


def test_a_runaway_agent_is_stopped(gw):
    codes = [gw.go(USD(1)).status_code for _ in range(200)]
    assert codes.count(200) == 20 and set(codes[20:]) == {429}
    assert len(gw.up.sent) == 20


def test_a_revoked_agent_stays_out_after_a_restart(tmp_path, monkeypatch):
    import core.gateway.xcp_gateway as g
    from fastapi.testclient import TestClient
    db = str(tmp_path / "b.db")
    fp = "0x" + "Ab" * 32
    for k, v in {"_ADMIN_TOKEN": "adm", "_LIMITS": None, "VERIFY_URL": "",
                 "registry": g.LocalRegistry(), "_BRAKES": B.Brakes(path=db)}.items():
        monkeypatch.setattr(g, k, v)
    c = TestClient(g.app)
    r = c.post("/admin/revoke", json={"footprint": fp}, headers={"authorization": "Bearer adm"})
    assert r.json()["permanent"] is True
    # A new process: nothing in memory, the same file.
    monkeypatch.setattr(g, "registry", g.LocalRegistry())
    monkeypatch.setattr(g, "_BRAKES", B.Brakes(path=db, clock=lambda: time.time() + 99 * B.DAY))
    g.registry.bind(7, fp.lower(), tier="A2xH2")
    assert g.verify_session(fp.lower(), 7)[0] is False
    r = c.post("/v1/session/open", json={"footprint": fp.lower(), "agentId": 7})
    assert r.status_code == 403, r.text
    # Without a file, the answer says it will not last.
    monkeypatch.setattr(g, "_BRAKES", B.Brakes())
    r = c.post("/admin/revoke", json={"footprint": fp}, headers={"authorization": "Bearer adm"})
    assert r.json() == {"revoked": True, "footprint": fp, "permanent": False}


def test_production_with_a_policy_needs_somewhere_to_remember(tmp_path):
    (tmp_path / "p").write_text("* MAY mcp:tools/x\n")
    env = {**os.environ, "XCP_PROFILE": "production", "XCP_POSTURE": "enforce",
           "XCP_SECURITY": "1", "XCP_ADMIN_TOKEN": "t", "XCP_REGISTRAR": "mtls",
           "XCP_CLIENT_CA_BUNDLE": "ca.pem", "XCP_MANDATE_SIGNERS": addr(SPONSOR),
           "XCP_JOURNAL": str(tmp_path / "j"), "XCP_POLICY": str(tmp_path / "p"), "PYTHONPATH": str(ROOT)}
    start = lambda **k: subprocess.run(
        [sys.executable, "-c", "import core.gateway.xcp_gateway"], cwd=ROOT,
        env={**env, **k}, capture_output=True, text=True)
    assert "XCP_BRAKES_DB" in start().stderr
    ok = start(XCP_BRAKES_DB=str(tmp_path / "b.db"))
    assert ok.returncode == 0, ok.stderr[-600:]
    assert start(XCP_BRAKES_DB=str(tmp_path / "b.db"), XCP_LOOP_LIMIT="x").returncode


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
