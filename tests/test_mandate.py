"""
test_mandate.py — who may grant authority, and to whom.

An agent must not be able to write its own permissions. These tests are the attacks.
"""
from __future__ import annotations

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
from fastapi.testclient import TestClient

from protocol import mandate as M
from protocol.hashing import keccak256

SPONSOR, AGENT_KEY = "0x" + "11" * 32, "0x" + "22" * 32
addr = lambda k: Account.from_key(k).address.lower()
A, B = "0x" + "ab" * 32, "0x" + "cd" * 32
TOOL = "mcp:tools/search"


def signed(key=SPONSOR, agent=A, scope=(TOOL,), secs=600, **over):
    m = M.sign(key, agent=agent, scope=list(scope),
               not_after=int(time.time()) + secs, mandate_id="m1")
    return {**m, **over}


def why(m, fp=A, scope=TOOL, signers=(addr(SPONSOR),), root=""):
    return M.refusal(m, footprint=fp, scope=scope, signers=signers, root=root)


# ── the rules ──

def test_a_good_mandate_and_every_way_to_spoil_it():
    assert why(signed()) == ""
    assert why(signed(scope=["mcp:tools/*"])) == ""
    for m, reason in (
            (signed(AGENT_KEY), "does not trust"),
            (signed(AGENT_KEY, delegator=Account.from_key(SPONSOR).address),
             "not signed by its delegator"),
            (signed(signature=""), "not signed"),
            (signed(signature="0x00"), "invalid"),
            (signed(signature=None), "not signed"),
            (signed(mandateScope=["*"]), "delegator"),
            (signed(notAfter=int(time.time()) + 700), "delegator"),
            (signed(agent=B), "another agent"),
            ({**signed(), "agent": ""}, "does not name the agent"),
            (signed(secs=-1), "expired"),
            (signed(secs=91 * 86400), "90 days"),
            (signed(notAfter=True), "integer"),
            (signed(notAfter="9999999999"), "integer"),
            (signed(mandateScope="mcp:tools/search"), "list"),
            (signed(mandateScope=[]), "list"),
            (signed(scope=["mcp:tools/other"]), "not granted"),
            ({}, "mandateId"), (None, "object"), ([], "object")):
        assert reason in why(m), (reason, why(m))
    assert "another agent" in why(signed(), fp=B)
    assert "does not trust" in why(signed(), signers=())
    assert why(signed(), scope="") != ""


def test_a_mandate_root_vouches_only_for_what_is_in_it():
    mine, other = signed(AGENT_KEY), signed(AGENT_KEY, scope=["mcp:tools/pay"])
    leaves = [bytes.fromhex(M.leaf_of(m)[2:]) for m in (mine, other)]
    root = "0x" + keccak256(b"".join(sorted(leaves))).hex()
    proof = ["0x" + leaves[1].hex()]
    assert why({**mine, "proof": proof}, signers=(), root=root) == ""
    assert why(mine, signers=(), root=M.leaf_of(mine)) == "", "a tree of one"
    # Claiming the root as one's own leaf.
    forged = signed(AGENT_KEY, scope=["*"])
    for f in ({**forged, "leaf": root}, {**forged, "leaf": root, "proof": []},
              {**forged, "proof": proof}, {**forged, "proof": "x"},
              {**forged, "proof": [None]}, {**forged, "proof": ["0x"]}):
        assert "does not trust" in why(f, signers=(), root=root)
    for empty in ("", M.NO_ROOT, "0x", "junk"):
        assert "does not trust" in why(mine, signers=(), root=empty)


def test_a_mistyped_signer_is_an_error_not_an_empty_list():
    assert M.signers_from(" , ") == frozenset()
    assert M.signers_from(Account.from_key(SPONSOR).address) == {addr(SPONSOR)}
    with pytest.raises(ValueError):
        M.signers_from("0x1234")


def test_command_line():
    import os
    run = lambda env, *a: subprocess.run(
        [sys.executable, "-m", "protocol.mandate", "sign", "--agent", A,
         "--scope", TOOL, *a], cwd=ROOT, capture_output=True, text=True,
        env={**os.environ, **env})
    ok = run({"XCP_MANDATE_KEY": SPONSOR})
    assert why(json.loads(ok.stdout)) == ""
    assert run({"XCP_MANDATE_KEY": ""}).returncode == 1
    assert run({"XCP_MANDATE_KEY": SPONSOR}, "--hours", "9999").returncode == 1


# ── the verifier ──

ADMIN = {"authorization": "Bearer adm"}


@pytest.fixture
def ver(monkeypatch):
    import core.verifier.xcp_verifier as v
    monkeypatch.setattr(v, "_ADMIN_TOKEN", "adm")
    monkeypatch.setattr(v, "MANDATE_SIGNERS", frozenset({addr(SPONSOR)}))
    monkeypatch.setattr(v, "registry", v.Registry())
    monkeypatch.setattr(v, "_cache", {})
    c = TestClient(v.app)
    c.mod = v
    c.bind = lambda **k: c.post("/admin/bind", json={"footprint": A, "agentId": 7, **k},
                                headers=ADMIN)
    c.ask = lambda m, fp=A, **k: c.post(
        "/mandate", json={"footprint": fp, "scope": TOOL, "proof": m, **k}).json()
    c.alive = lambda: c.post("/verify", json={"footprint": A}).json()["valid"]
    return c


def test_verifier_admin_needs_the_token(ver, monkeypatch):
    for h in ({}, {"authorization": "Bearer nope"}, {"authorization": "Bearer "}):
        assert ver.post("/admin/bind", json={"footprint": A}, headers=h).status_code == 401
        assert ver.post(f"/admin/revoke/{A}", headers=h).status_code == 401
    assert ver.bind().status_code == 200 and ver.alive()
    monkeypatch.setattr(ver.mod, "_ADMIN_TOKEN", "")
    for h in (ADMIN, {"authorization": "Bearer "}, {}):
        assert ver.post(f"/admin/revoke/{A}", headers=h).status_code == 401
    assert ver.alive()


def test_verifier_judges_the_signature_and_uses_its_own_root(ver):
    assert "no valid session" in ver.ask(signed())["reason"]
    ver.bind()
    assert ver.ask(signed()) == {"ok": True, "reason": ""}
    assert not ver.ask(signed(signature=""))["ok"]
    forged = signed(AGENT_KEY, scope=["*"])
    assert not ver.ask(forged)["ok"]
    # The caller does not get to say what the root is.
    assert not ver.ask(forged, mandateRoot=M.leaf_of(forged), root=M.leaf_of(forged))["ok"]
    ver.bind(mandateRoot=M.leaf_of(forged))
    assert ver.ask(forged)["ok"], "the registry's own root does count"


def test_verifier_revocation_works_in_both_modes_and_sticks(ver):
    class Chain:                      # a contract that says yes to everyone
        class functions:
            @staticmethod
            def verifySession(fp):
                return type("C", (), {"call": lambda s: (True, 7, b"\0" * 32, b"\3")})()
    ver.bind()
    ver.mod.registry._contract = Chain
    ver.mod._cache.clear()
    assert ver.alive()
    assert ver.bind().status_code == 409, "on chain, the contract does the binding"
    assert ver.post(f"/admin/revoke/{A}", headers=ADMIN).status_code == 200
    assert not ver.alive()
    ver.mod.registry._contract = None
    ver.bind()
    assert not ver.alive(), "binding again does not undo a revocation"
    assert not ver.ask(signed())["ok"]


# ── the gateway ──

@pytest.fixture
def gw(monkeypatch):
    import core.gateway.xcp_gateway as g
    for k, val in {"_LIMITS": None, "VERIFY_URL": "", "POSTURE": "enforce",
                   "_POLICY": None, "_STANDING": None, "_ADMIN_TOKEN": "adm",
                   "MANDATE_SIGNERS": frozenset({addr(SPONSOR)}),
                   "registry": g.LocalRegistry(),
                   "UPSTREAMS": {"s": "http://up/mcp"}}.items():
        monkeypatch.setattr(g, k, val)
    sent = []

    class Up:
        async def post(self, url, json=None, headers=None):
            sent.append(json)
            return type("R", (), {"content": b"{}", "status_code": 200})()
    monkeypatch.setattr(g, "_upstream_client", lambda: Up())
    for fp in (A, B):
        g.registry.bind(7, fp, tier="A2xH2")
    c = TestClient(g.app)
    c.mod, c.sent = g, sent
    c.go = lambda path, body, m, fp=A: c.post(path, json=body, headers={
        "XCP-Agent-Identity": f"7;8453;{fp}", "XCP-Mandate": json.dumps(m)})
    c.tool = lambda m, tool="search", fp=A: c.go(
        "/v1/a2t/call", {"server": "s", "tool": tool, "arguments": {}}, m, fp)
    return c


PATHS = [("/v1/a2t/call", {"server": "s", "tool": "x", "arguments": {}}, "mcp:tools/x"),
         ("/v1/a2a/delegate", {"peerDid": "bob", "task": {}}, "a2a:delegate/bob"),
         ("/v1/t2t/pipe", {"src": "a", "dst": "b", "payload": {}}, "t2t:chain/a->b")]


@pytest.mark.parametrize("path,body,scope", PATHS)
def test_no_path_takes_an_agents_own_word(gw, path, body, scope):
    for m in (signed(AGENT_KEY, scope=["*"]), signed(scope=["*"], agent=B),
              {"mandateScope": ["*"], "notAfter": int(time.time()) + 60}, [], "x"):
        assert gw.go(path, body, m).status_code == 403
    assert gw.sent == []
    assert gw.go(path, body, signed(scope=[scope])).status_code == 200


def test_policy_governs_every_path(gw, monkeypatch):
    import policy
    everything = signed(scope=["*"])
    use = lambda *rules: [monkeypatch.setattr(gw.mod, k, x, raising=False) for k, x in {
        "_POLICY": policy.parse_text("\n".join(rules)), "_policy_eval": policy.evaluate,
        "_PReq": policy.Request}.items()]
    use("* MAY nothing:else [reversible]")
    for path, body, _ in PATHS:
        r = gw.go(path, body, everything)
        assert r.status_code == 403 and "policy denied" in r.text, path
    # The policy language can name each of them exactly.
    use(*(f"* MAY {scope} [reversible]" for _, _, scope in PATHS))
    for path, body, _ in PATHS:
        assert gw.go(path, body, everything).status_code == 200, path
    assert gw.go("/v1/t2t/pipe", {"src": "a", "dst": "z"}, everything).status_code == 403
    use("* MAY a2a:delegate/bob up to 10 USD [reversible]")
    pay = {"peerDid": "bob", "task": {"amount_minor": 11, "currency": "USD"}}
    assert gw.go("/v1/a2a/delegate", pay, everything).status_code == 403


def test_a_relayed_call_meets_policy_and_the_argument_firewall(gw, monkeypatch):
    import federation.delegation as D
    import policy
    from types import SimpleNamespace as NS
    g = gw.mod
    fresh = lambda d: D.DelegationTicket(               # noqa: E731
        origin_domain="o", origin_node="0x1", agent_id=7, chain_id=1, footprint=A,
        expires_at=int(time.time()) + 60, nonce=os.urandom(8).hex(), scope=d["scope"])
    monkeypatch.setattr(D.DelegationTicket, "from_dict", staticmethod(fresh))
    monkeypatch.setattr(D, "admit", lambda *a, **k: NS(
        admitted=True, problems=[], effective_tier="A1xH1"))
    for k, x in {"TOOL_RELAY": True, "_FED": NS(peers={}), "_CLUSTER": None,
                 "_NODE_RECORD": NS(node_id="0x2"), "_fed_limit": lambda *a: None,
                 "_policy_eval": policy.evaluate, "_PReq": policy.Request,
                 "_POLICY": policy.parse_text("* MAY mcp:tools/ok [reversible]")}.items():
        monkeypatch.setattr(g, k, x, raising=False)
    relay = lambda tool: gw.post("/v1/tool/relay", json={
        "ticket": {"scope": f"mcp:tools/{tool}"}, "task": {"server": "s", "tool": tool, "arguments": {"q": "1"}}})
    assert relay("ok").status_code == 200
    assert relay("forbidden").status_code == 403
    monkeypatch.setattr(g, "_argument_check",
                        lambda c, t, a: g.JSONResponse({"error": "firewall"}, 400))
    assert relay("ok").status_code == 400
    assert len(gw.sent) == 1


def test_in_production_policy_knows_an_agent_by_its_certificate(monkeypatch):
    import core.gateway.xcp_gateway as g
    c = g.Ctx(agent_id=7, footprint=A)
    assert c.subject == "7"
    monkeypatch.setattr(g, "PRODUCTION", True)
    monkeypatch.setattr(g, "VERIFY_URL", "")
    assert c.subject == A, "the caller chose the number 7"
    monkeypatch.setattr(g, "VERIFY_URL", "http://v")
    assert c.subject == "7", "a registry vouched for it"


def test_the_kill_switch_reaches_sessions_the_verifier_vouches_for(gw, monkeypatch):
    g = gw.mod

    class Verifier:
        asked = []

        def __init__(self, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): pass

        def post(self, url, json=None):
            Verifier.asked.append((url, json))
            body = ({"ok": Verifier.ok, "reason": "no"} if url.endswith("/mandate")
                    else {"valid": True, "agentId": 7, "mandateRoot": "0x"})
            return type("R", (), {"json": lambda s: body})()
    monkeypatch.setattr(g, "VERIFY_URL", "http://v")
    monkeypatch.setattr(g.httpx, "Client", Verifier)
    Verifier.ok = True
    assert gw.tool(signed()).status_code == 200
    assert Verifier.asked[-1][1]["footprint"] == A
    monkeypatch.setattr(g, "REGISTRAR", type("R", (), {"ceiling": 2}))
    assert g.verify_session(A, 7)[2].tier == "A1xH0"
    Verifier.ok = "yes"
    assert gw.tool(signed()).status_code == 403, "only true is true"
    Verifier.ok = True
    # Both are asked, and either can refuse.
    assert gw.tool(signed(AGENT_KEY)).status_code == 403
    r = gw.post("/admin/revoke", json={"footprint": A}, headers=ADMIN)
    assert r.json()["revoked"] is True
    assert gw.tool(signed()).status_code == 401
    assert gw.post("/v1/session/open", json={"footprint": A, "agentId": 7}).status_code == 403


def test_production_refuses_to_start_when_anyone_can_sign(tmp_path):
    import os
    env = {**os.environ, "XCP_PROFILE": "production", "XCP_POSTURE": "enforce",
           "XCP_SECURITY": "1", "XCP_ADMIN_TOKEN": "t", "XCP_REGISTRAR": "mtls",
           "XCP_CLIENT_CA_BUNDLE": "ca.pem", "XCP_VERIFY_URL": "",
           "XCP_JOURNAL": str(tmp_path / "j"),
           "PYTHONPATH": str(ROOT)}
    run = lambda **k: subprocess.run([sys.executable, "-c",
                                      "import core.gateway.xcp_gateway"], cwd=ROOT,
                                     env={**env, **k}, capture_output=True, text=True)
    bad = run()
    assert bad.returncode and "XCP_MANDATE_SIGNERS" in bad.stderr
    assert run(XCP_MANDATE_SIGNERS="oops").returncode
    ok = run(XCP_MANDATE_SIGNERS=addr(SPONSOR))
    assert ok.returncode == 0, ok.stderr[-800:]


def test_production_can_still_log_why_a_call_failed():
    """Settings are read at module level, where a name used for one can hide a function."""
    import ast
    tree = ast.parse((ROOT / "core" / "gateway" / "xcp_gateway.py").read_text())
    functions = {n.name for n in tree.body if isinstance(n, (ast.FunctionDef,
                                                             ast.AsyncFunctionDef))}
    hidden = set()
    for top in tree.body:
        if isinstance(top, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        hidden |= {n.id for n in ast.walk(top) if isinstance(n, ast.Name)
                   and isinstance(n.ctx, ast.Store) and n.id in functions}
    assert not hidden, f"assigned at module level over a function: {hidden}"


def test_a_remembered_signature_vouches_for_nothing_else(monkeypatch):
    """The signature is checked once. Everything it is asked about is checked again."""
    from eth_account import Account
    key, fp, now = "0x" + "71" * 32, "0x" + "9a" * 32, int(time.time())
    who = Account.from_key(key).address.lower()
    m = M.sign(key, agent=fp, scope=["mcp:tools/a"], not_after=now + 60, mandate_id="m")
    ask = lambda m=m, **k: M.refusal(m, **{"footprint": fp, "scope": "mcp:tools/a",  # noqa: E731
                                           "signers": {who}, "now": now, **k})
    monkeypatch.setattr(M, "_SIGNERS", type(M._SIGNERS)())
    monkeypatch.setattr(M, "MAX_REMEMBERED", 3)
    assert ask() == "" and len(M._SIGNERS) == 1
    assert ask(now=now + 61) and ask(footprint="0x" + "9b" * 32) and ask(scope="mcp:tools/b")
    assert ask(signers=()) and ask(chain_id=1)
    for change in ({"mandateScope": ["*"]}, {"notAfter": now + 99}, {"mandateId": "n"},
                   {"delegator": "0x" + "11" * 20}, {"signature": "0x" + "00" * 65},
                   {"signature": "0x" + "00" * 5000}):
        assert ask({**m, **change}, scope="mcp:tools/b" if "mandateScope" in change
                   else "mcp:tools/a"), change
    assert len(M._SIGNERS) == 1, "a stranger's attempts are not remembered"
    for i in range(9):
        assert ask(M.sign(key, agent=fp, scope=["mcp:tools/a"], not_after=now + 60,
                          mandate_id=str(i))) == ""
    assert len(M._SIGNERS) == 3


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
