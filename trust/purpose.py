"""
trust.purpose — why an agent is acting, for whom, and under which laws.

A mandate says what an agent MAY do. It does not say what the work is FOR, and
an agent that keeps to its scopes while optimising the wrong thing breaks
nothing a scope check can see. This module makes the purpose a signed record
that a person issues. A call that serves one earns a wider reach; a call that
serves none is treated as penitent. trust.standing decides what that means.

A record states three things:

  · the PURPOSE: the workflow, who benefits, and the scopes it needs
  · the PROXIES: any metric being optimised, what human good it stands for, and
    the condition under which people stop trusting it
  · the BACKGROUND: the organisation behind the agent, its jurisdiction, the
    laws it works under, the accountable role, and how people cope without it

WHAT IS CHECKED
---------------
Signature by a key the operator trusts, the agents named, the scopes needed,
the scopes a cited law forbids, an expiry of at most 90 days, and a call count
after which a person must review and sign again. A person can also suspend a
purpose at once, which stops every agent working under it.

WHAT IS NOT
-----------
Whether the purpose is good, whether the agent sincerely pursues it, whether a
cited law really applies, or whether the organisation exists. The gateway checks
that an accountable signer SAID so. Call counts are held in memory by one
process: a restart clears them and replicas do not share them. To end a purpose
for good, remove its record from the register.

    python -m trust.purpose template > purposes.json
    XCP_PURPOSE_KEY=0x… python -m trust.purpose sign purposes.json
    python -m trust.purpose check purposes.json --signer 0x…

Status: XCP is a draft proposal. Not legal advice.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

MAX_LIFETIME = 90 * 86400
MAX_REVIEW_CALLS = 1_000_000

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_COUNTRY = re.compile(r"^[A-Z]{2}(-[A-Z0-9]{1,3})?$")
_FOOTPRINT = re.compile(r"^0x[0-9a-f]{64}$")

_TOP = {"id", "statement", "beneficiaries", "agents", "scopes", "metrics",
        "background", "notAfter", "reviewAfterCalls", "signature"}


class PurposeError(Exception):
    pass


def _covers(granted: str, requested: str) -> bool:
    if granted.endswith("*"):
        return requested.startswith(granted[:-1])
    return granted == requested


def _text(v: Any) -> bool:
    return isinstance(v, str) and bool(v.strip())


def _texts(v: Any) -> bool:
    return isinstance(v, list) and bool(v) and all(_text(x) for x in v)


def _int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def problems(rec: Any, now: Optional[int] = None) -> list[str]:
    """Everything wrong with a record's content. Empty means well-formed."""
    if not isinstance(rec, dict):
        return ["a purpose record must be an object"]
    n = int(time.time()) if now is None else now
    out: list[str] = []
    # An unknown field is a typo or a limit the author believes in and we ignore.
    for k in sorted(set(rec) - _TOP):
        out.append(f"unknown field {k!r}")
    if not (isinstance(rec.get("id"), str) and _ID.match(rec["id"])):
        out.append("id must be 1-64 letters, digits, '.', '_' or '-'")
    if not _text(rec.get("statement")):
        out.append("statement must say what the work is for")
    if not _texts(rec.get("beneficiaries")):
        out.append("beneficiaries must name who the work is meant to help")
    agents = rec.get("agents")
    if not (_texts(agents) and all(_FOOTPRINT.match(a) for a in agents)):
        out.append("agents must list certificate footprints (0x + 64 lowercase hex)")
    if not _texts(rec.get("scopes")):
        out.append("scopes must list what the purpose needs")
    elif any(s.strip() == "*" for s in rec["scopes"]):
        out.append("a purpose that needs every scope ('*') is not a purpose")

    na = rec.get("notAfter")
    if not _int(na):
        out.append("notAfter must be a unix time")
    elif na > n + MAX_LIFETIME:
        out.append("notAfter is more than 90 days away; purposes are renewed, "
                   "not permanent")
    rc = rec.get("reviewAfterCalls")
    if not (_int(rc) and 0 < rc <= MAX_REVIEW_CALLS):
        out.append(f"reviewAfterCalls must be between 1 and {MAX_REVIEW_CALLS}")

    metrics = rec.get("metrics")
    if not isinstance(metrics, list):
        out.append("metrics must be a list; use [] if nothing is being optimised")
    else:
        for i, m in enumerate(metrics):
            if not (isinstance(m, dict) and set(m) == {"name", "standsFor", "stopWhen"}
                    and all(_text(v) for v in m.values())):
                out.append(f"metrics[{i}] must give name, standsFor and stopWhen")

    bg = rec.get("background")
    want = {"organisation", "jurisdiction", "laws", "accountable", "humanFallback"}
    if not isinstance(bg, dict) or set(bg) != want:
        out.append("background must give exactly: " + ", ".join(sorted(want)))
        return out
    for k in ("organisation", "accountable", "humanFallback"):
        if not _text(bg[k]):
            out.append(f"background.{k} must not be empty")
    if not (isinstance(bg["jurisdiction"], str)
            and _COUNTRY.match(bg["jurisdiction"])):
        out.append("background.jurisdiction must be an ISO 3166 code such as IE")
    laws = bg["laws"]
    if not (isinstance(laws, list) and laws):
        out.append("background.laws must cite at least one governing law")
    else:
        for i, law in enumerate(laws):
            if not (isinstance(law, dict)
                    and set(law) == {"cite", "why", "forbids"}
                    and _text(law["cite"]) and _text(law["why"])
                    and isinstance(law["forbids"], list)
                    and all(_text(s) for s in law["forbids"])):
                out.append(f"background.laws[{i}] must give cite, why and "
                           "forbids (a list of scopes, which may be empty)")
    return out


def digest(rec: dict[str, Any]) -> str:
    """Digest of everything the signer committed to."""
    from protocol.hashing import digest as _d
    body = {k: v for k, v in rec.items() if k != "signature"}
    return _d(json.dumps(body, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False).encode("utf-8"))


def _message(rec: dict[str, Any]):
    from eth_account.messages import encode_defunct
    # The prefix stops this signature being replayed as any other XCP message.
    return encode_defunct(text="XCP-Purpose-v1:" + digest(rec))


def sign(rec: dict[str, Any], private_key: str) -> dict[str, Any]:
    from protocol.signing import sign as _sign
    bad = problems(rec)
    if bad:
        raise PurposeError("; ".join(bad))
    sig = _sign(_message(rec), private_key)
    return {**rec, "signature": sig}


def signer_of(rec: dict[str, Any]) -> Optional[str]:
    from protocol.signing import signer as _signer
    try:
        return _signer(_message(rec), rec["signature"])
    except Exception:
        return None


@dataclass
class _Entry:
    rec: dict[str, Any]
    digest: str
    signer: str
    calls: int = 0
    suspended: str = ""


@dataclass
class Register:
    """The purposes one gateway recognises. Held by the operator, not the agent."""
    entries: dict[str, _Entry] = field(default_factory=dict)

    @staticmethod
    def load(records: Any, signers: Iterable[str],
             now: Optional[int] = None) -> "Register":
        from protocol.signing import SigningError, names
        try:
            trusted = names(signers, "XCP_PURPOSE_SIGNERS")
        except SigningError as e:
            raise PurposeError(str(e))
        if not trusted:
            raise PurposeError("no trusted signer: set XCP_PURPOSE_SIGNERS to the "
                               "addresses of the people who may set a purpose")
        if not (isinstance(records, list) and records):
            raise PurposeError("the register must be a non-empty list of records")
        reg = Register()
        for i, rec in enumerate(records):
            bad = problems(rec, now)
            if bad:
                raise PurposeError(f"record {i}: " + "; ".join(bad))
            who = signer_of(rec)
            if who not in trusted:
                raise PurposeError(f"{rec['id']}: not signed by a trusted signer")
            if rec["id"] in reg.entries:
                raise PurposeError(f"duplicate purpose id {rec['id']!r}")
            reg.entries[rec["id"]] = _Entry(rec, digest(rec), who)
        return reg

    def check(self, purpose_id: str, footprint: str, scope: str,
              now: Optional[int] = None, review: bool = True) -> str:
        """Why this call does not serve the purpose, or '' if it does."""
        n = int(time.time()) if now is None else now
        if not purpose_id:
            return "no purpose stated"
        e = self.entries.get(purpose_id)
        # One answer for unknown and not-yours, so ids cannot be probed.
        if e is None or footprint.lower() not in e.rec["agents"]:
            return "purpose is not one this agent was given"
        if e.rec["notAfter"] <= n:
            return "purpose has expired and needs a person to renew it"
        if not any(_covers(s, scope) for s in e.rec["scopes"]):
            return f"{scope} does not serve this purpose"
        if review and e.calls >= e.rec["reviewAfterCalls"]:
            return "purpose is due for human review"
        return ""

    def _governing(self, footprint: str, purpose_id: str, scope: str) -> list[_Entry]:
        """
        The records whose laws and suspensions bind this call.

        The stated purpose if the call serves it. Otherwise every purpose this
        agent holds, so that leaving out XCP-Purpose, or naming another one,
        is not a way round a law or a suspension.
        """
        e = self.entries.get(purpose_id)
        mine = [x for x in self.entries.values()
                if footprint.lower() in x.rec["agents"]]
        if e in mine and any(_covers(s, scope) for s in e.rec["scopes"]):
            return [e]
        return mine

    def forbidden(self, footprint: str, purpose_id: str, scope: str) -> str:
        """The law that forbids this call, or ''. Beats a scope also listed."""
        for e in self._governing(footprint, purpose_id, scope):
            for law in e.rec["background"]["laws"]:
                if any(_covers(f, scope) for f in law["forbids"]):
                    return law["cite"]
        return ""

    def stopped(self, footprint: str, purpose_id: str, scope: str) -> str:
        """Why a person suspended the work this call belongs to, or ''."""
        for e in self._governing(footprint, purpose_id, scope):
            if e.suspended and (e.rec["id"] == purpose_id or any(
                    _covers(s, scope) for s in e.rec["scopes"])):
                return e.suspended
        return ""

    def spend(self, purpose_id: str) -> None:
        """Count one admitted call towards the next review."""
        self.entries[purpose_id].calls += 1

    def suspend(self, purpose_id: str, reason: str) -> bool:
        e = self.entries.get(purpose_id)
        if e is None:
            return False
        e.suspended = reason
        return True

    def background(self, purpose_id: str) -> dict[str, Any]:
        """What an upstream is told about who is behind the call."""
        e = self.entries[purpose_id]
        bg = e.rec["background"]
        return {"purpose": purpose_id, "digest": e.digest,
                "organisation": bg["organisation"],
                "jurisdiction": bg["jurisdiction"],
                "laws": [law["cite"] for law in bg["laws"]],
                "accountable": bg["accountable"]}


TEMPLATE = [{
    "id": "invoice-triage",
    "statement": "Sort supplier invoices so people are paid correctly and on time.",
    "beneficiaries": ["suppliers", "accounts payable staff"],
    "agents": ["0x" + "00" * 32],
    "scopes": ["mcp:tools/invoice.read", "mcp:tools/invoice.flag"],
    "metrics": [{"name": "invoices sorted per hour",
                 "standsFor": "suppliers being paid on time",
                 "stopWhen": "more than 2% of sampled invoices are misfiled"}],
    "background": {
        "organisation": "Example Ltd", "jurisdiction": "IE",
        "laws": [{"cite": "GDPR Art. 5(1)(b)",
                  "why": "Invoice contacts may not be reused for another purpose.",
                  "forbids": ["mcp:tools/marketing.*"]}],
        "accountable": "Head of Finance Operations",
        "humanFallback": "Staff sort the queue by hand from the shared inbox."},
    "notAfter": 0, "reviewAfterCalls": 5000}]


def main(argv: Optional[list[str]] = None) -> int:
    import argparse
    import os
    ap = argparse.ArgumentParser(prog="python -m trust.purpose")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("template", help="print an example register")
    s = sub.add_parser("sign", help="sign every record, using XCP_PURPOSE_KEY")
    s.add_argument("file")
    c = sub.add_parser("check", help="verify a register as the gateway would")
    c.add_argument("file")
    c.add_argument("--signer", action="append", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "template":
        t = json.loads(json.dumps(TEMPLATE))
        t[0]["notAfter"] = int(time.time()) + 30 * 86400
        print(json.dumps(t, indent=2))
        return 0
    try:
        with open(a.file, encoding="utf-8") as f:
            records = json.load(f)
        if a.cmd == "sign":
            key = os.getenv("XCP_PURPOSE_KEY", "")
            if not key:
                raise PurposeError("set XCP_PURPOSE_KEY to the signer's private key")
            signed = [sign(r, key) for r in records]
            with open(a.file, "w", encoding="utf-8") as f:
                json.dump(signed, f, indent=2, ensure_ascii=False)
            print(f"signed {len(signed)} purpose(s) as {signer_of(signed[0])}")
        else:
            reg = Register.load(records, a.signer)
            for pid, e in reg.entries.items():
                print(f"{pid}  {e.digest}  signed by {e.signer}")
    except (PurposeError, OSError, ValueError) as e:
        print(f"refused: {e}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
