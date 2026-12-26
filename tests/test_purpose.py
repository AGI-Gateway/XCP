"""
test_purpose.py — commandments 2 and 5 of the charter, as refusals.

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
from trust import purpose as P

KEY, OTHER = "0x" + "11" * 32, "0x" + "22" * 32
HUMAN = Account.from_key(KEY).address
FP, FP2 = "0x" + "ab" * 32, "0x" + "cd" * 32


def record(**over):
    r = copy.deepcopy(P.TEMPLATE[0])
    r.update(agents=[FP], notAfter=int(time.time()) + 3600, reviewAfterCalls=3,
             scopes=["mcp:tools/invoice.*", "mcp:tools/marketing.*",
                     "a2a:delegate/bob", "t2t:chain/a->b"])
    r.update(over)
    return r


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
    monkeypatch.setattr(g, "_PURPOSES", P.Register.load([P.sign(record(), KEY)], [HUMAN]))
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
             "XCP-Mandate": json.dumps({"mandateScope": list(scopes),
                                        "notAfter": int(time.time()) + 60})}
        if pid is not None:
            h["XCP-Purpose"] = pid
        return c.post(path, headers=h, json=body or {
            "server": "s", "tool": tool, "arguments": {}})
    call.client, call.seen, call.g = c, seen, g
    return call


def refused(r, text):
    assert r.status_code == 403 and text in r.json()["reason"], r.text


def test_a_call_that_serves_its_purpose_cites_who_is_behind_it(gw):
    assert gw().status_code == 200
    bg = json.loads(gw.seen[0]["XCP-Agent-Background"])
    assert (bg["organisation"], bg["jurisdiction"]) == ("Example Ltd", "IE")
    assert bg["laws"] == ["GDPR Art. 5(1)(b)"] and bg["accountable"]


def test_a_full_mandate_does_not_substitute_for_a_purpose(gw):
    refused(gw(pid=None), "no purpose stated")
    refused(gw(tool="payroll.read"), "does not serve this purpose")
    refused(gw(agent=8, fp=FP2), "not one this agent was given")
    refused(gw(pid="invented"), "not one this agent was given")
    assert gw.seen == []


def test_a_cited_law_beats_a_scope_the_author_also_listed(gw):
    refused(gw(tool="marketing.send"), "forbidden under GDPR")


def test_a_person_must_review_and_refusals_do_not_use_the_allowance(gw):
    for _ in range(5):
        gw(tool="payroll.read")
        assert gw(scopes=["mcp:tools/none"]).status_code == 403
    assert [gw().status_code for _ in range(3)] == [200] * 3
    refused(gw(), "due for human review")


@pytest.mark.parametrize("path,good,bad", [
    ("/v1/a2a/delegate", {"peerDid": "bob"}, {"peerDid": "eve"}),
    ("/v1/t2t/pipe", {"src": "a", "dst": "b"}, {"src": "a", "dst": "z"}),
])
def test_delegation_and_tool_chains_need_a_purpose_too(gw, path, good, bad):
    assert gw(path=path, body=good).status_code == 200
    refused(gw(path=path, body=bad), "does not serve this purpose")
    refused(gw(path=path, body=good, pid=None), "no purpose stated")


def test_a_relayed_call_is_checked_against_this_nodes_own_register(gw, monkeypatch):
    import federation.delegation as D
    from types import SimpleNamespace as NS
    ticket = NS(origin_domain="o", origin_node="0x1", cluster_id="", agent_id=7,
                chain_id=1, footprint=FP, expires_at=int(time.time()) + 60)
    monkeypatch.setattr(D.DelegationTicket, "from_dict", staticmethod(lambda d: ticket))
    monkeypatch.setattr(D, "admit", lambda *a, **k: NS(
        admitted=True, problems=[], effective_tier="A1xH1"))
    g = gw.g
    for k, v in {"TOOL_RELAY": True, "_FED": NS(peers={}), "_CLUSTER": None,
                 "_NODE_RECORD": NS(node_id="0x2"),
                 "_fed_limit": lambda *a: None}.items():
        monkeypatch.setattr(g, k, v, raising=False)
    body = {"ticket": {}, "task": {"server": "s", "tool": "invoice.read"}}
    refused(gw(path="/v1/tool/relay", body=body, pid=None), "no purpose stated")
    assert gw.seen == []
    assert gw(path="/v1/tool/relay", body=body).status_code == 200
    assert "XCP-Agent-Background" in gw.seen[0]


def test_a_person_can_suspend_a_purpose_and_an_agent_cannot(gw):
    url, body = "/admin/purpose/suspend", {"purpose": "invoice-triage",
                                           "reason": "3% misfiled"}
    assert gw.client.post(url, json=body).status_code == 401
    assert gw().status_code == 200
    auth = {"authorization": "Bearer t"}
    assert gw.client.post(url, json={**body, "reason": ""}, headers=auth).status_code == 400
    assert gw.client.post(url, json={**body, "purpose": "x"}, headers=auth).status_code == 404
    assert gw.client.post(url, json=body, headers=auth).json()["suspended"]
    refused(gw(), "3% misfiled")


def test_without_a_register_nothing_changes(gw, monkeypatch):
    monkeypatch.setattr(gw.g, "_PURPOSES", None)
    assert gw(pid=None).status_code == 200
    assert "XCP-Agent-Background" not in gw.seen[0]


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
