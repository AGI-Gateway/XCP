"""
test_external_review.py — the attacks of the external review, and the ones found while
checking it. docs/external-review.md says which is which.

    python tests/test_external_review.py
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "security")]

from eth_account import Account
from fastapi.testclient import TestClient

from federation import delegation as D, statement as S
from federation.identity import node_id_from_address
from federation.node import NodeRecord, Peer, PeerTrust
from protocol import mandate as M
from protocol.hashing import digest
from trustfirewall import delegation as TD, edge as E, stateless as ST
from trustfirewall.firewall import PolicyError, ServerClass, TrustFirewall
from trustfirewall.replay import Memory, Shared

AGENT, THIEF, SPONSOR = ("0x" + c * 64 for c in "123")
EDGE, DC1, DC2 = ("0x" + c * 64 for c in "456")
addr = lambda k: Account.from_key(k).address           # noqa: E731
FP, OTHER = "0x" + "ab" * 32, "0x" + "cd" * 32
HOST, SECRET = "bank.example", "vault-7.internal 10.9.8.7"


# ── the firewall library: XCP-EA-01 to 04 ──

def firewall(**kw):
    fw = TrustFirewall(**kw)
    fw.load_lattice()
    fw.classify(HOST, ServerClass.CONTRACTED)
    fw.trust_agent(7, signer=addr(AGENT), tier="A1xH1", spend_cap_minor=100)
    return fw


def cred(key=AGENT, *, method="tools/call", name="search", body=b"{}", **kw):
    kw = {"agent_id": 7, "footprint": FP, "tier": "A1xH1", **kw}
    return ST.mint(key, chain_id=8453, mcp_method=method, mcp_name=name, body=body, **kw)


def ask(fw, c, peer=FP, method="tools/call", name="search", body=b"{}", **more):
    return fw.decide({"mcp-method": method, "mcp-name": name,
                      "xcp-request-credential": c.to_header(), **more}, body,
                     server_host=HOST, peer_footprint=peer)


def test_an_agent_cannot_promote_itself():
    """EA-01: a credential signed with the attacker's own key, saying anything it likes."""
    good = ask(firewall(), cred(spend_cap_minor=100))
    assert good.binding and good.spend_cap_minor == 100, good.reason
    for c, why in (
            (cred(THIEF, tier="A2xH2", spend_cap_minor=10**9), "not agent 7's key"),
            (cred(THIEF), "not agent 7's key"),
            (cred(agent_id=8), "agent 8 is not known"),
            (cred(tier="A2xH2"), "claims A2xH2"), (cred(tier="A1xH2"), "claims A1xH2"),
            (cred(tier="A9xH9"), "not a tier"), (cred(tier=""), "not a tier"),
            (cred(spend_cap_minor=101), "spending cap"), (cred(spend_cap_minor=-1), "cap"),
            (cred(mandate_root="0x" + "ee" * 32), "mandate root")):
        d = ask(firewall(), c)
        assert not d.allowed and why in d.reason, (why, d.reason)
        assert d.spend_cap_minor == 0 and d.settlement == "none"


def test_a_registrar_can_answer_and_its_silence_refuses():
    from trustfirewall.firewall import AgentRecord
    fw = firewall(resolve=lambda a, c: AgentRecord(addr(THIEF), "A2xH2") if a == 8 else None)
    assert ask(fw, cred(THIEF, agent_id=8)).allowed
    assert not ask(fw, cred(THIEF, agent_id=9)).allowed

    def away(a, c):
        raise ConnectionError(SECRET)
    d = ask(firewall(resolve=away), cred(agent_id=8))
    assert not d.allowed and "cannot be checked" in d.reason and "10.9" not in d.reason


def test_the_certificate_is_the_one_on_the_connection():
    """EA-04: the claim is compared with the connection, and no claim replaces it."""
    for peer, why in ((OTHER, "another certificate"), ("", "is not known")):
        d = ask(firewall(), cred(), peer=peer)
        assert not d.allowed and why in d.reason, d.reason
    fw = firewall()
    fw.trust_agent(7, signer=addr(AGENT), tier="A1xH1", footprint=OTHER)
    assert "not agent 7's certificate" in ask(fw, cred()).reason


def test_a_signature_alone_verifies_nothing(monkeypatch):
    c, call = cred(), {"mcp_method": "tools/call", "mcp_name": "search", "body": b"{}"}
    assert "whose key" in ST.verify(c, **call)[0]
    assert ST.verify(c, expected_signer=addr(AGENT), **call) == []
    assert ST.verify(c, expected_signer=addr(THIEF), **call)
    # Without the library nothing was checked, and nothing said so.
    monkeypatch.setattr(ST, "_ETH", False)
    assert "cannot be checked" in ST.verify(c, expected_signer=addr(AGENT), **call)[0]


def test_every_signature_check_refuses_without_its_library(monkeypatch):
    import federation.cluster
    import federation.identity
    import federation.transport
    import receipts.receipt
    import inspect
    for m in (D, TD, federation.cluster, federation.identity, federation.transport,
              receipts.receipt, ST):
        assert "elif _ETH:" not in inspect.getsource(m), f"{m.__name__} skips the check"
    t = ticket()
    monkeypatch.setattr(D, "_ETH", False)
    assert not admit(t).admitted


def test_the_same_call_does_not_happen_twice(monkeypatch):
    """EA-02."""
    fw, c = firewall(), cred()
    assert ask(fw, c).binding
    assert "used before" in ask(fw, c).reason
    assert ask(fw, cred()).binding, "a new credential for the same call is a new call"
    read = cred(method="tools/list", name="")
    assert ask(fw, read, method="tools/list", name="").allowed
    assert ask(fw, read, method="tools/list", name="").allowed, "reading twice is harmless"
    monkeypatch.setattr(ST.secrets, "token_hex", lambda n: "")
    assert not ask(firewall(), cred()).allowed, "without a nonce it cannot be told apart"


def test_a_refused_call_does_not_use_the_credential_up():
    fw, c = firewall(), cred()
    fw.classify(HOST, ServerClass.UNKNOWN)
    assert not ask(fw, c).allowed
    fw.classify(HOST, ServerClass.CONTRACTED)
    assert ask(fw, c).binding


class _Redis:
    """The one command that matters, as Redis does it: in one step."""

    def __init__(self):
        self.names, self.lock = set(), threading.Lock()

    def first(self, name, until):
        with self.lock:
            new = name not in self.names
            self.names.add(name)
            return new


def test_many_at_once_and_through_many_firewalls():
    c, one = cred(), firewall()
    with ThreadPoolExecutor(16) as pool:
        assert sum(d.binding for d in pool.map(lambda _: ask(one, c), range(64))) == 1
    shared = Shared(_Redis())
    fws, c = [firewall(replay=shared) for _ in range(4)], cred()
    with ThreadPoolExecutor(16) as pool:
        assert sum(d.binding for d in pool.map(lambda i: ask(fws[i % 4], c), range(64))) == 1


def test_a_memory_that_cannot_answer_refuses():
    class Down:
        def first(self, name, until):
            raise ConnectionError(SECRET)
    d = ask(firewall(replay=Down()), cred())
    assert not d.allowed and "cannot be known" in d.reason and "10.9" not in d.reason
    now = [100.0]
    m = Memory(most=2, clock=lambda: now[0])
    assert m.first("a", 110) and m.first("b", 110)
    assert not m.first("c", 110), "full: it must not forget one to make room"
    now[0] = 111
    assert m.first("c", 120)


def test_no_policy_is_not_permission(monkeypatch):
    """EA-03."""
    fw = TrustFirewall()
    fw.classify(HOST, ServerClass.CONTRACTED)
    fw.trust_agent(7, signer=addr(AGENT), tier="A1xH1")
    d = ask(fw, cred())
    assert not d.allowed and "not granted" in d.reason
    assert not fw.status()["policyLoaded"]
    import trust.tiers

    def broken():
        raise RuntimeError("corrupt")
    for table in (broken, lambda: [], lambda: [{"cell": "A1xH1"}]):
        monkeypatch.setattr(trust.tiers, "lattice_table", table)
        with pytest.raises(PolicyError):
            TrustFirewall().load_lattice()
    with pytest.raises(PolicyError):
        TrustFirewall(posture="off")


def test_only_the_edge_can_vouch_for_a_certificate():
    """EA-04, behind a load balancer."""
    fw = lambda: firewall(edges=[addr(EDGE)], audience="fw-1")     # noqa: E731
    call = {"mcp_method": "tools/call", "mcp_name": "search", "body": b"{}"}
    note = lambda key=EDGE, **k: E.attest(                         # noqa: E731
        key, **{"footprint": FP, "audience": "fw-1", **call, **k})
    assert ask(fw(), cred(), peer="", **{E.H_EDGE: note()}).binding
    old = int(time.time()) - E.MAX_AGE - 2
    for h, why in ((note(THIEF), "not signed by an edge"), (note(audience="fw-2"), "another fi"),
                   (note(body=b"[]"), "another request"), (note(now=old), "out of date"),
                   (note(footprint=OTHER), "another certificate"), ("junk", "cannot be read")):
        d = ask(fw(), cred(), peer="", **{E.H_EDGE: h})
        assert not d.allowed and why in d.reason, (why, d.reason)
    # Said by the process itself, but the edge said nothing: the edge is the one to ask.
    assert "did not say" in ask(fw(), cred()).reason
    assert "no edge is trusted" in ask(firewall(), cred(), **{E.H_EDGE: note()}).reason
    assert E.strip({"XCP-Edge-Attestation": "x", "XCP_Edge_Attestation": "y", "a": "b"}) == \
        {"a": "b"}
    with pytest.raises(PolicyError):
        TrustFirewall(edges=[addr(EDGE)])


# ── the same mistake elsewhere: whoever signs, names themselves ──

def test_a_chain_of_authority_starts_at_the_sponsor():
    link = lambda k: [TD.grant(k, delegator="sponsor", delegate="b",    # noqa: E731
                               scopes=["*"])]
    keys = {"sponsor": addr(SPONSOR)}
    assert TD.verify_chain(link(SPONSOR), keys=keys) == []
    assert "not signed with sponsor's key" in str(TD.verify_chain(link(THIEF), keys=keys))
    assert "nobody said" in str(TD.verify_chain(link(SPONSOR), keys={}))


def test_money_moves_on_the_two_keys_agreed():
    from receipts import (CallChain, TaskSpec, accept_receipt, build_receipt, open_escrow,
                          sign_receipt, verify_bundle)
    from receipts.escrow import EscrowError
    task = TaskSpec(task_id="t", payer_agent=1, payee_agent=2, description="d",
                    amount_minor=5, rail="x402", deadline=int(time.time()) + 600)
    chain = CallChain()
    chain.record(agent_id=2, scope="s", tool="t", args={}, result={})
    signed = lambda k: sign_receipt(k, build_receipt(task, chain, "out"))   # noqa: E731
    esc = open_escrow(task, payee_address=addr(AGENT), payer_address=addr(SPONSOR))
    assert esc.deliver(signed(THIEF), chain), "a stranger delivered"
    good = signed(AGENT)
    assert esc.deliver(good, chain) == []
    for step in (lambda: None, lambda: accept_receipt(THIEF, good, 1)):
        step()
        with pytest.raises(EscrowError):
            esc.accept(1)
        assert not esc.ready_to_release()
    assert verify_bundle(esc.bundle(), expected_payer_address=addr(SPONSOR))
    accept_receipt(SPONSOR, good, 1)
    esc.accept(1)
    assert esc.ready_to_release()
    b = esc.bundle()
    assert verify_bundle(b, None, addr(AGENT), addr(SPONSOR)) == []
    assert verify_bundle(b, None, addr(THIEF), addr(SPONSOR))
    with pytest.raises(TypeError):
        open_escrow(task)


# ── federation: tickets, statements and addresses ──

TASK = {"server": "s", "tool": "search", "arguments": {}}


def node(key):
    return node_id_from_address(addr(key))


def ticket(key=DC1, task=TASK, scope="mcp:tools/search", **k):
    return D.mint(key, **{**dict(
        origin_node=node(DC1), origin_domain="dc1", audience="dc2", agent_id=7, chain_id=8453,
        footprint=FP, asserted_tier="A2xH2", scope=scope, task=task), **k})


def admit(t, task=TASK):
    return D.admit(t, audience="dc2", self_node_id=node(DC2), task=task, origin_is_peer=True)


def become(g, monkeypatch, key, domain, peers):
    from federation import Federation
    fed = Federation(self_domain=domain, self_node_id=node(key))
    for d, k in peers.items():
        fed.peers[d] = Peer(domain=d, node_id=node(k), gateway_url=f"https://{d}.example",
                            trust=PeerTrust.PEERED, serves=("s",))
    for k, v in {"_FED": fed, "_NODE_KEY": key, "_NODE_DOMAIN": domain, "_CLUSTER": None,
                 "_NODE_RECORD": NodeRecord(domain=domain, node_id=node(key),
                                            gateway_url=f"https://{domain}.example"),
                 "_fed_limit": lambda *a: None}.items():
        monkeypatch.setattr(g, k, v)


@pytest.fixture
def gw(monkeypatch, capsys):
    import core.gateway.xcp_gateway as g
    from trust.brakes import Brakes
    for k, val in {"_LIMITS": None, "VERIFY_URL": "", "POSTURE": "enforce", "_POLICY": None,
                   "_STANDING": None, "MANDATE_SIGNERS": frozenset({addr(SPONSOR).lower()}),
                   "registry": g.LocalRegistry(), "UPSTREAMS": {"s": "http://up/mcp"},
                   "A2A_ACCEPT": True, "TOOL_RELAY": True, "_BRAKES": Brakes()}.items():
        assert hasattr(g, k), k
        monkeypatch.setattr(g, k, val)
    g.registry.bind(7, FP, tier="A2xH2")
    c = TestClient(g.app)
    c.g, c.sent, c.answer = g, [], b'{"result":"done"}'

    class Up:
        async def post(self, url, json=None, headers=None):
            if json["method"] == "tools/call":
                c.sent.append(json)
            if isinstance(c.answer, Exception):
                raise c.answer
            return type("R", (), {"content": c.answer, "status_code": 200, "headers": {}})()
    monkeypatch.setattr(g, "_upstream_client", lambda: Up())

    def go(path, body, scope, **h):
        m = M.sign(SPONSOR, agent=FP, scope=[scope], not_after=int(time.time()) + 600,
                   mandate_id="m")
        return c.post(path, json=body, headers={"XCP-Agent-Identity": f"7;8453;{FP}",
                                                "XCP-Mandate": json.dumps(m), **h})
    c.call = lambda server="s", **h: go("/v1/a2t/call", {**TASK, "server": server},
                                        "mcp:tools/search", **h)
    c.delegate = lambda: go("/v1/a2a/delegate", {
        "peerDid": "bob", "destination": "dc2", "task": TASK}, "a2a:delegate/bob")
    c.accept = lambda t, task=TASK: c.post("/v1/a2a/accept",
                                           json={"ticket": t.to_dict(), "task": task})
    c.relay = lambda t, task=TASK: c.post("/v1/tool/relay",
                                          json={"ticket": t.to_dict(), "task": task})
    c.become = lambda key, domain, peers: become(g, monkeypatch, key, domain, peers)
    c.log = lambda: capsys.readouterr().out
    return c


def test_a_ticket_works_once(gw):
    """Whoever had seen a ticket could have its call made until it expired."""
    gw.become(DC2, "dc2", {"dc1": DC1})
    t = ticket()
    assert gw.relay(t).status_code == 200
    again = gw.relay(t)
    assert again.status_code == 403 and "used before" in again.text
    assert gw.accept(t).status_code == 403, "nor by the other door"
    assert len(gw.sent) == 1
    t = ticket()
    assert gw.accept(t).json()["admitted"] and not gw.accept(t).json()["admitted"]
    bad = ticket(key=THIEF)
    bad.nonce = (good := ticket()).nonce
    assert gw.accept(bad).status_code == 403
    assert gw.accept(good).status_code == 200, "a forged ticket used the real one up"


def test_a_ticket_for_one_tool_is_not_for_another(gw):
    gw.become(DC2, "dc2", {"dc1": DC1})
    pay = {**TASK, "tool": "pay"}
    r = gw.relay(ticket(task=pay), pay)
    assert r.status_code == 403 and "not for this tool" in r.text and not gw.sent


@pytest.mark.parametrize("answer,state", [
    (b'{"result":"done"}', "executed"), (b'{"error":{"code":1,"message":"no"}}', "failed"),
    (b'{"result":{"isError":true,"content":[]}}', "failed"),
    (httpx.ConnectError(SECRET), "failed"), (httpx.ReadTimeout(SECRET), "unknown")])
def test_the_destination_signs_what_it_did(gw, answer, state):
    """EA-05."""
    gw.become(DC2, "dc2", {"dc1": DC1})
    gw.answer, t = answer, ticket()
    r = gw.relay(t)
    said = S.from_header(r.headers[S.HEADER])
    kw = {"node_id": node(DC2), "states": S.RELAY_STATES, "result": r.content}
    assert said["state"] == state and S.problem(said, t, **kw) == ""
    assert "10.9.8.7" not in r.text
    assert "another result" in S.problem(said, t, **{**kw, "result": b"{}"})
    assert "another ticket" in S.problem(said, ticket(), **kw)
    assert "not signed by" in S.problem(said, t, **{**kw, "node_id": node(DC1)})
    assert "not signed by" in S.problem({**said, "state": "unknown", "tier": "x"}, t, **kw)
    assert "not an answer" in S.problem(said, t, **{**kw, "states": S.ACCEPT_STATES})
    for junk in (None, [], {}, {**said, "more": 1}, {**said, "signature": 5}):
        assert S.problem(junk, t, **kw)


def across(gw, monkeypatch, change=lambda r: r):
    """dc1 asks dc2, and `change` is somebody on the way (or a dc2 that lies)."""
    import federation.peerfetch as P
    g = gw.g

    class Client:
        async def post(self, url, json=None, headers=None):
            gw.become(DC2, "dc2", {"dc1": DC1})
            g.UPSTREAMS = {"s": "http://up/mcp"}
            try:
                r = await asyncio.to_thread(
                    lambda: TestClient(g.app).post(url.split(".example")[1], json=json))
            finally:
                gw.become(DC1, "dc1", {"dc2": DC2})
                g.UPSTREAMS = {}
            return change(r)

        async def aclose(self):
            pass
    monkeypatch.setattr(P, "peer_client", lambda *a, **k: Client())
    monkeypatch.setattr("security.xcpsec.egress.check_url", lambda u, *a: u)
    monkeypatch.setattr(g, "TOOL_FALLBACK", True)
    monkeypatch.setattr(g, "UPSTREAMS", {})
    gw.become(DC1, "dc1", {"dc2": DC2})


def altered(**fields):
    def change(r):
        doc = r.json()
        doc["statement"] = {**doc["statement"], **fields} if fields else None
        return httpx.Response(r.status_code, json=doc)
    return change


def test_a_delegation_says_only_what_there_is_evidence_for(gw, monkeypatch):
    across(gw, monkeypatch)
    r = gw.delegate().json()
    assert r["state"] == "accepted" and r["statement"]["by"] == node(DC2), r
    assert S.problem(r["statement"], D.DelegationTicket.from_dict(r["ticket"]),
                     node_id=node(DC2), states=S.ACCEPT_STATES) == ""
    for change in (altered(), altered(state="refused"), altered(ticket="0x"),
                   lambda r: httpx.Response(200, json={"admitted": True}),
                   lambda r: httpx.Response(200, json=[1]),
                   lambda r: httpx.Response(200, text="yes!")):
        across(gw, monkeypatch, change)
        r = gw.delegate().json()
        assert r["delivered"] and r["state"] == "delivered" and "statement" not in r, r
        assert r["evidenceMissing"]


def test_a_relayed_result_carries_the_peers_signature_or_none(gw, monkeypatch):
    across(gw, monkeypatch)
    r = gw.call()
    assert r.status_code == 200, r.text
    assert S.from_header(r.headers[S.HEADER])["result"] == digest(r.content)
    assert "state=executed" in gw.log()
    across(gw, monkeypatch, lambda r: httpx.Response(200, content=b'{"result":"lie"}',
                                                     headers=r.headers))
    r = gw.call()
    assert S.HEADER not in r.headers
    assert "no evidence (it is about another result)" in gw.log()


def test_a_name_that_changes_its_answer_gets_nowhere(monkeypatch):
    """The name was looked up to be checked, and looked up again to connect."""
    import federation.peerfetch as P
    from security.xcpsec import egress
    for k in ("XCP_ALLOW_INSECURE_PEERS", "XCP_PRIVATE_PEER_CIDRS", "HTTPS_PROXY",
              "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(k, raising=False)
    answers, dialled = [], []

    def lookup(host, *a, **k):
        return [(2, 1, 6, "", (answers.pop(0) if len(answers) > 1 else answers[0], 0))]
    monkeypatch.setattr(egress.socket, "getaddrinfo", lookup)

    def dial(address, *a, **k):
        dialled.append(address[0])
        raise OSError("stop here")
    monkeypatch.setattr(P.socket, "create_connection", dial)

    async def fetch():
        c = P.peer_client(3)
        net = c._transport._pool._network_backend

        class Net:
            async def connect_tcp(self, host, port, **k):
                dialled.append(host)
                raise httpx.ConnectError("stop here")
        net._inner = Net()
        async with c:
            await c.get("https://peer.example/x")
    for get in (fetch, lambda: P.peer_certificate_der("https://peer.example")):
        for second, reached in (("169.254.169.254", []), ("10.0.0.1", []), ("127.0.0.1", []),
                                ("93.184.216.34", ["93.184.216.34"])):
            dialled.clear()
            answers[:] = [second]
            with pytest.raises(Exception):
                asyncio.run(get())
            assert dialled == reached, (second, dialled)


# ── the gateway ──

def test_the_gateway_never_believed_a_credential_about_itself(gw):
    """EA-01 is about the library. The gateway takes tier and key from elsewhere."""
    r = gw.call(**{"XCP-Request-Credential": cred(THIEF, tier="A2xH2").to_header(),
                   "XCP-Agent-Identity": f"7;8453;{OTHER}"})
    assert r.status_code in (401, 403) and not gw.sent
    src = (ROOT / "core" / "gateway" / "xcp_gateway.py").read_text()
    assert "TrustFirewall" not in src


def test_an_error_tells_the_caller_nothing_about_the_inside(gw, monkeypatch):
    """EA-07."""
    for e in (httpx.ConnectError(SECRET), httpx.ReadTimeout(SECRET), ValueError(SECRET)):
        gw.answer = e
        r = gw.call()
        assert r.status_code == 502 and "10.9.8.7" not in r.text and "vault" not in r.text
        assert "10.9.8.7" in gw.log(), "the operator needs to know"
    gw.answer = httpx.ConnectError("a\nforged log line")
    gw.call()
    assert "\nforged" not in gw.log()
    monkeypatch.setattr(gw.g, "VERIFY_URL", "http://127.0.0.1:1/" + SECRET.split()[0])
    r = gw.call()
    assert r.status_code in (401, 403) and "vault" not in r.text and "refused" not in r.text
    assert "verifier error" in gw.log()


def test_only_sealed_credentials_are_forwarded_if_asked(gw, monkeypatch):
    """EA-06: whom a plain key was issued for cannot be seen, so it can be refused."""
    from vault.sealed import generate_recipient_key, seal
    _, pub = generate_recipient_key()
    h = lambda v: {"XCP-Upstream-Credential": v, "XCP-Upstream-Audience": "s"}  # noqa: E731
    assert gw.call(**h("sk-plain")).status_code == 200
    monkeypatch.setattr(gw.g, "SEALED_ONLY", True)
    import base64
    fake = base64.urlsafe_b64encode(b'{"key":"sk-plain"}').decode()
    for plain in ("sk-plain", fake, "e30", "bnVsbA"):
        r = gw.call(**h(plain))
        assert r.status_code == 400 and "sealed" in r.text, r.text
    assert gw.call(**h(seal("sk", pub))).status_code == 200
    assert gw.call().status_code == 200, "none is needed"


def test_a_call_without_a_retry_key_can_be_refused(gw, monkeypatch):
    assert gw.call().status_code == 200
    monkeypatch.setattr(gw.g, "REQUIRE_KEY", True)
    r = gw.call()
    assert r.status_code == 428 and "Idempotency-Key" in r.text
    assert gw.call(**{"Idempotency-Key": "k"}).status_code == 200
    assert gw.call(**{"Idempotency-Key": "k"}).headers["idempotent-replayed"] == "true"
    assert len(gw.sent) == 2


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
