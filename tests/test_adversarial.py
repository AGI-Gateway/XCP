"""
test_adversarial.py — the red-team scenarios, written as the rule they must not break.

Each test takes the view of an attacker with one of the five footholds a reviewer
cares about — a rogue agent, a malicious tool server, a malicious peer, a stolen
credential, a hostile operator — and asserts the defence holds. A failure here is a
real escalation, not a style nit, so these run in CI with the rest.

They exercise the pure decision functions directly (no network, no sockets), because
that is where the refusals are decided and where a reviewer can reproduce them
offline. The over-the-wire equivalents live in test_oauth, test_lane, test_mandate,
test_brakes and test_private_federation.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from eth_account import Account

from federation import NodeIdentity, delegation as D
from policy import Request, evaluate, parse_text
from protocol import identity as I, mandate as M
from security.xcpsec import egress as E

FP_A = "0x" + "ab" * 32            # one agent's certificate footprint
FP_B = "0x" + "cd" * 32            # another's
SPONSOR = "0x" + "11" * 32         # a delegator the node trusts
STRANGER = "0x" + "99" * 32        # one it does not
addr = lambda k: Account.from_key(k).address


# ── a rogue agent cannot forge its way in ───────────────────────────────────

@pytest.mark.parametrize("header", [
    "+1;8453;" + FP_A,             # a non-canonical integer another parser reads
    "1;8453;" + FP_A + ";x",       # a fourth field this build does not understand
    "1;8453",                      # too few fields
    "1; 8453 ;" + FP_A,            # inner whitespace is not stripped away
])
def test_a_malformed_identity_is_refused_not_normalised(header):
    with pytest.raises(I.IdentityError):
        I.parse(header)


def test_a_footprint_is_taken_verbatim_so_it_cannot_alias_a_binding():
    # OWS (space/tab) around the value is removed; nothing else is. A footprint
    # dressed with other whitespace stays distinct from the registered one.
    assert I.parse("  1;8453;" + FP_A + "  ").footprint == FP_A
    dressed = I.parse("1;8453;" + FP_A + "\u00a0").footprint
    assert dressed != FP_A and dressed.endswith("\u00a0")
    # Case is preserved, so "0xAB…" and "0xab…" are not silently the same lookup.
    assert I.parse("1;8453;0xAB").footprint == "0xAB"


def test_an_agent_cannot_sign_its_own_mandate():
    m = M.sign(STRANGER, agent=FP_A, scope=["mcp:tools/*"],
               not_after=int(time.time()) + 60, mandate_id="m")
    why = M.refusal(m, footprint=FP_A, scope="mcp:tools/pay",
                    signers=frozenset({addr(SPONSOR).lower()}))
    assert "does not trust" in why
    # Signed by a delegator the node trusts, it is accepted.
    good = M.sign(SPONSOR, agent=FP_A, scope=["mcp:tools/*"],
                  not_after=int(time.time()) + 60, mandate_id="m")
    assert M.refusal(good, footprint=FP_A, scope="mcp:tools/pay",
                     signers=frozenset({addr(SPONSOR).lower()})) == ""


def test_a_mandate_for_one_agent_cannot_be_replayed_by_another():
    m = M.sign(SPONSOR, agent=FP_A, scope=["mcp:tools/*"],
               not_after=int(time.time()) + 60, mandate_id="m")
    why = M.refusal(m, footprint=FP_B, scope="mcp:tools/pay",
                    signers=frozenset({addr(SPONSOR).lower()}))
    assert "given to another agent" in why


def test_editing_a_signed_mandate_breaks_it():
    m = M.sign(SPONSOR, agent=FP_A, scope=["mcp:tools/read"],
               not_after=int(time.time()) + 60, mandate_id="m")
    m["mandateScope"] = ["mcp:tools/*"]        # widen the grant after signing
    why = M.refusal(m, footprint=FP_A, scope="mcp:tools/pay",
                    signers=frozenset({addr(SPONSOR).lower()}))
    assert why and "not signed by its delegator" in why or "invalid" in why


@pytest.mark.parametrize("mutate,expect", [
    (lambda m: m.update(notAfter=int(time.time()) - 1), "expired"),
    (lambda m: m.pop("notAfter"), "integer"),
    (lambda m: m.update(mandateScope=[]), "non-empty"),
    (lambda m: m.update(notAfter=int(time.time()) + 999 * 86400), "90 days"),
])
def test_a_mandate_without_sound_bounds_is_refused(mutate, expect):
    m = M.sign(SPONSOR, agent=FP_A, scope=["mcp:tools/*"],
               not_after=int(time.time()) + 60, mandate_id="m")
    mutate(m)
    why = M.refusal(m, footprint=FP_A, scope="mcp:tools/read",
                    signers=frozenset({addr(SPONSOR).lower()}))
    assert expect in why


def test_a_mandate_does_not_cover_a_scope_it_never_named():
    m = M.sign(SPONSOR, agent=FP_A, scope=["mcp:tools/read"],
               not_after=int(time.time()) + 60, mandate_id="m")
    assert "not granted" in M.refusal(
        m, footprint=FP_A, scope="mcp:tools/pay",
        signers=frozenset({addr(SPONSOR).lower()}))


# ── institutional policy cannot be talked around ────────────────────────────

def test_policy_denies_what_it_does_not_mention():
    p = parse_text("FinanceAgent MAY mcp:tools/read [reversible]")
    d = evaluate(p, Request(subject="FinanceAgent", action="mcp:tools/pay",
                            tier="A2xH2"))
    assert not d.allowed and "denies by default" in d.reason


def test_an_explicit_prohibition_beats_a_permission():
    p = parse_text("FinanceAgent MUST NOT mcp:tools/pay [irreversible]\n"
                   "FinanceAgent MAY mcp:tools/pay up to 100 USD [reversible]")
    d = evaluate(p, Request(subject="FinanceAgent", action="mcp:tools/pay",
                            tier="A2xH2", amount_minor=10, currency="USD"))
    assert not d.allowed


def test_an_amount_cannot_be_hidden_by_omitting_or_exceeding_it():
    p = parse_text("FinanceAgent MAY mcp:tools/pay up to 100 USD [reversible]")
    over = evaluate(p, Request(subject="FinanceAgent", action="mcp:tools/pay",
                               tier="A2xH2", amount_minor=500, currency="USD"))
    assert not over.allowed and "exceeds the limit" in over.reason
    none = evaluate(p, Request(subject="FinanceAgent", action="mcp:tools/pay",
                               tier="A2xH2", currency="USD"))
    assert not none.allowed and "does not state one" in none.reason
    ok = evaluate(p, Request(subject="FinanceAgent", action="mcp:tools/pay",
                             tier="A2xH2", amount_minor=50, currency="USD"))
    assert ok.allowed


def test_an_irreversible_act_cannot_proceed_without_a_person():
    p = parse_text("FinanceAgent MAY mcp:tools/wipe [irreversible]")
    d = evaluate(p, Request(subject="FinanceAgent", action="mcp:tools/wipe",
                            tier="A2xH2"))
    assert not d.allowed and d.effect == "require_approval"


def test_a_low_tier_cannot_reach_a_high_floor_act():
    p = parse_text("FinanceAgent MAY mcp:tools/pay up to 100 USD [costly]")
    d = evaluate(p, Request(subject="FinanceAgent", action="mcp:tools/pay",
                            tier="A0xH0", amount_minor=10, currency="USD"))
    assert not d.allowed and "requires tier" in d.reason


# ── a malicious or captured peer cannot spend a delegation it was not given ──

def _ticket(node_key, *, audience="dest.example", tier="A2xH2", task, ttl=120, now=None):
    ident = NodeIdentity.from_key(node_key)
    return D.mint(node_key, origin_node=ident.node_id, origin_domain="origin.example",
                  audience=audience, agent_id=7, chain_id=8453, footprint=FP_A,
                  asserted_tier=tier, scope="mcp:tools/read", task=task, ttl=ttl, now=now)


def _admit(ticket, *, audience="dest.example", task, peer=True, cluster=None,
           self_node="0x" + "ee" * 32, ceiling="A2xH2"):
    return D.admit(ticket, audience=audience, self_node_id=self_node,
                   ceiling=ceiling, task=task, origin_is_peer=peer,
                   origin_in_cluster=cluster)


def test_a_genuine_delegation_is_admitted_and_never_widened():
    task = {"server": "crm", "tool": "read", "arguments": {}}
    t = _ticket(SPONSOR, tier="A2xH2", task=task)
    a = _admit(t, task=task, ceiling="A1xH0")
    assert a.admitted and a.effective_tier == "A1xH0" and not D.widens("A2xH2", a.effective_tier)


@pytest.mark.parametrize("make,expect", [
    (lambda task: _admit(_ticket(SPONSOR, audience="dest.example", task=task),
                         audience="other.example", task=task),
     "different destination"),
    (lambda task: _admit(_ticket(SPONSOR, task=task), task={"server": "x"}),
     "not the task"),
    (lambda task: _admit(_ticket(SPONSOR, task=task), task=task, peer=False),
     "not a verified peer"),
    (lambda task: _admit(_ticket(SPONSOR, task=task), task=task,
                         self_node=NodeIdentity.from_key(SPONSOR).node_id),
     "already on the delegation path"),
    (lambda task: _admit(_ticket(SPONSOR, task=task, ttl=1,
                                 now=int(time.time()) - 3600), task=task),
     "expired"),
])
def test_a_delegation_is_refused_when_its_bounds_do_not_hold(make, expect):
    task = {"server": "crm", "tool": "read", "arguments": {}}
    a = make(task)
    assert not a.admitted and any(expect in p for p in a.problems)


def test_a_ticket_signed_by_a_stranger_does_not_verify():
    task = {"server": "crm", "tool": "read", "arguments": {}}
    # Mint with one key but claim another node's id: the signature cannot match.
    ident = NodeIdentity.from_key(SPONSOR)
    t = D.mint(STRANGER, origin_node=ident.node_id, origin_domain="origin.example",
               audience="dest.example", agent_id=7, chain_id=8453, footprint=FP_A,
               asserted_tier="A2xH2", scope="mcp:tools/read", task=task)
    a = _admit(t, task=task)
    assert not a.admitted and any("not signed by the node" in p for p in a.problems)


# ── the gateway cannot be aimed at internal infrastructure ──────────────────

def test_no_cidr_declaration_can_re_admit_metadata_or_loopback():
    # Even declaring the enclosing range, the always-denied addresses stay denied.
    meta = E.EgressPolicy(private_networks=E.parse_private_networks("169.254.0.0/16"))
    with pytest.raises(E.EgressDenied):
        E.check_url("https://169.254.169.254/latest/meta-data", meta)
    loop = E.EgressPolicy(private_networks=E.parse_private_networks("127.0.0.0/8"))
    with pytest.raises(E.EgressDenied):
        E.check_url("https://127.0.0.1/", loop)


def test_a_private_address_is_refused_unless_its_range_is_declared():
    with pytest.raises(E.EgressDenied):
        E.check_url("https://10.40.0.9/", E.EgressPolicy())
    ok = E.EgressPolicy(private_networks=E.parse_private_networks("10.40.0.0/16"))
    assert E.check_url("https://10.40.0.9/", ok) == "https://10.40.0.9/"


@pytest.mark.parametrize("url", [
    "http://example.com/",                 # plain HTTP, no confidentiality
    "https://user:pass@example.com/",      # credentials smuggled in the URL
    "ftp://example.com/",                  # a scheme that is not the web
])
def test_an_unsafe_url_shape_is_refused_before_it_is_fetched(url):
    with pytest.raises(E.EgressDenied):
        E.check_url(url, E.EgressPolicy())


def test_an_over_broad_declaration_is_rejected_as_disabling_the_guard():
    with pytest.raises(E.EgressConfigError):
        E.parse_private_networks("0.0.0.0/0")


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
