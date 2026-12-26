"""
trust.standing — three tiers of workflow, and how work moves between them.

    HELL     unproven. Suspicious by default, slow, killed on its first conflict.
    HEARTH   purgatory. Aligned with the charter through a signed purpose, faster,
             and downgraded only by a consensus of judges.
    HEAVEN   plenary. Granted by every judge, no standing limit on speed, and lost
             the moment the agent's fingerprint is involved in a conflict.

A workflow is one agent (its certificate footprint) working on one purpose. A
call that serves no signed purpose of that agent is that agent's Hell traffic.

STANDING IS SPEED, NOT PERMISSION
---------------------------------
Every tier passes the same mandate, policy and argument checks first. Heaven
cannot reach anything Hell could not; it gets there without queueing. A person's
suspension and a cited law stop a call in every tier, Heaven included, because
the charter's fourth commandment has no exception for the trusted.

WHAT COUNTS AS A CONFLICT
-------------------------
A call the mandate, the policy, the argument firewall or a cited law refused.
In Hell it kills all of that agent's Hell traffic at once. There is no setting
that turns this off. In Hearth it is recorded for the judges. In Heaven it
returns the workflow to Hearth, and a fresh unanimous vote is needed to go back.

A kill stops at Hell on purpose. The request that caused it only NAMES a
footprint, so a kill that reached an agent's Hearth or Heaven work would let an
impostor shut down someone else's trusted workflow with one bad call.

LIMITS
------
Standing is no stronger than the proof that a caller owns its footprint. Without
XCP_STANDING_STATE, kills and judgments last until restart. Each gateway keeps
its own; they are not shared. A kill stops the next call, not one already sent.

    XCP_JUDGE_KEY=0x… python -m trust.standing vote case.json \\
        --audience gw-1 --agent 0x… --purpose invoice-triage \\
        --verdict heaven --reason "90 days clean"

Status: XCP is a draft proposal.
"""

from __future__ import annotations

import json
import os
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Iterable, Optional

from .purpose import Register

MIN_JUDGES = 3
CASE_LIFETIME = 7 * 86400
VERDICTS = ("hell", "hearth", "heaven", "release")
_CASE = {"audience", "agent", "purpose", "verdict", "reason", "issuedAt"}


class StandingError(Exception):
    pass


class Tier(str, Enum):
    HELL = "hell"
    HEARTH = "hearth"
    HEAVEN = "heaven"


@dataclass(frozen=True)
class Rates:
    """Calls per minute. Heaven has none; the ordinary rate limiter still applies."""
    hell: int = 10            # one agent's Hell traffic
    hell_pool: int = 60       # all Hell traffic together, so it cannot crowd out the rest
    hearth: int = 120         # one Hearth workflow

    @staticmethod
    def parse(text: str) -> "Rates":
        if not text.strip():
            return Rates()
        try:
            hell, pool, hearth = (int(x) for x in text.split(","))
            r = Rates(hell, pool, hearth)
        except (TypeError, ValueError):
            raise StandingError("XCP_STANDING_RATES must be three whole numbers: "
                                "hell,hell pool,hearth")
        if not 0 < r.hell <= r.hell_pool or r.hell > r.hearth:
            raise StandingError("XCP_STANDING_RATES must keep hell above zero and no "
                                "faster than the hell pool or hearth")
        return r


@dataclass
class Outcome:
    tier: Tier
    refusal: str = ""
    retry_after: int = 0      # set only when the call may be tried again
    purpose: str = ""
    note: str = ""


class _Windows:
    """Sliding one-minute counts, bounded in memory."""

    def __init__(self, clock: Callable[[], float], keep: int = 10_000) -> None:
        self._w: OrderedDict[str, deque] = OrderedDict()
        self._clock, self._keep = clock, keep

    def take(self, wants: list[tuple[str, int]]) -> int:
        """Take one from every window, or none. Returns seconds to wait, or 0."""
        now, held = self._clock(), []
        for key, rate in wants:
            q = self._w.setdefault(key, deque())
            self._w.move_to_end(key)
            while q and q[0] <= now - 60:
                q.popleft()
            if len(q) >= rate:
                return max(1, int(q[0] + 60 - now) + 1)
            held.append(q)
        for q in held:
            q.append(now)
        while len(self._w) > self._keep:
            self._w.popitem(last=False)
        return 0


def _message(case: dict[str, Any]):
    from eth_account.messages import encode_defunct
    from protocol.hashing import digest
    body = {k: case[k] for k in sorted(_CASE)}
    return encode_defunct(text="XCP-Judgment-v1:" + digest(json.dumps(
        body, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")))


def vote(case: dict[str, Any], private_key: str) -> dict[str, Any]:
    """Add one judge's signature to a case."""
    from eth_account import Account
    sig = Account.sign_message(_message(case), private_key=private_key).signature.hex()
    sig = sig if sig.startswith("0x") else "0x" + sig
    return {**case, "signatures": [*case.get("signatures", []), sig]}


class Standing:
    def __init__(self, register: Register, *, judges: Iterable[str] = (),
                 audience: str = "", rates: Rates = Rates(), path: str = "",
                 clock: Callable[[], float] = time.time) -> None:
        self.register, self.audience, self.rates = register, audience, rates
        self.judges = {j.strip().lower() for j in judges if j.strip()}
        if self.judges and len(self.judges) < MIN_JUDGES:
            raise StandingError(f"XCP_JUDGES needs at least {MIN_JUDGES} judges; "
                                "fewer is an opinion, not a consensus")
        both = self.judges & {e.signer for e in register.entries.values()}
        if both:
            raise StandingError("a judge may not judge purposes they signed: "
                                + ", ".join(sorted(both)))
        self._clock, self._path = clock, path
        self._windows = _Windows(clock)
        self._s: dict[str, Any] = {"killed": {}, "downgraded": {}, "heaven": {},
                                   "suspended": {}, "changed": {}, "conflicts": {}}
        if path and os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    loaded = json.load(f)
                if set(loaded) != set(self._s) or not all(
                        isinstance(v, dict) for v in loaded.values()):
                    raise ValueError("unexpected contents")
            except (OSError, ValueError) as e:
                raise StandingError(f"standing state {path} is unreadable ({e}); "
                                    "starting without it would forget every kill")
            self._s = loaded
            for pid, why in self._s["suspended"].items():
                register.suspend(pid, why)
        elif path:
            self._save()      # fail now, not on the first kill

    # ── state ──
    def _save(self) -> None:
        if not self._path:
            return
        tmp = f"{self._path}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self._s, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self._path)

    def _changed(self, *keys: str, at: Optional[int] = None) -> None:
        for k in keys:
            self._s["changed"][k] = int(self._clock()) if at is None else at
        try:
            self._save()
        except OSError as e:
            # The decision stands in memory; losing the disk must not undo a kill.
            print(f"[standing] WARNING: state not saved ({e}); it will be lost "
                  "on restart", flush=True)

    @staticmethod
    def _key(fp: str, pid: str) -> str:
        return f"{fp}|{pid}"

    # ── where a call stands ──
    def tier_of(self, fp: str, pid: str, scope: str) -> tuple[Tier, str]:
        """The tier, and for Hell the reason."""
        why = self.register.check(pid, fp, scope, now=int(self._clock()),
                                  review=False)
        if why:
            return Tier.HELL, why
        k, e = self._key(fp, pid), self.register.entries[pid]
        if k in self._s["downgraded"]:
            return Tier.HELL, f"downgraded by the judges: {self._s['downgraded'][k]}"
        # Bound to the exact record: a purpose edited after the vote is a new one.
        if self._s["heaven"].get(k) == e.digest:
            return Tier.HEAVEN, ""
        if e.calls >= e.rec["reviewAfterCalls"]:
            return Tier.HELL, "purpose is due for human review"
        return Tier.HEARTH, ""

    def admit(self, fp: str, pid: str, scope: str) -> Outcome:
        """Decide one call that every authorization check has already allowed."""
        fp = fp.lower()
        stop = self.register.stopped(fp, pid, scope)
        tier, why = self.tier_of(fp, pid, scope)
        if stop:
            return Outcome(tier, f"purpose suspended by a person: {stop}")
        if tier is Tier.HELL and fp in self._s["killed"]:
            return Outcome(tier, "killed after a conflict: " + self._s["killed"][fp])
        cite = self.register.forbidden(fp, pid, scope)
        if cite:
            reason = f"{scope} is forbidden under {cite}"
            self.conflict(fp, pid, scope, reason)
            return Outcome(tier, reason)
        if tier is Tier.HELL:
            wait = self._windows.take([("hell:" + fp, self.rates.hell),
                                       ("hell", self.rates.hell_pool)])
        elif tier is Tier.HEARTH:
            wait = self._windows.take([(self._key(fp, pid), self.rates.hearth)])
        else:
            wait = 0
        if wait:
            return Outcome(tier, f"{tier.value} traffic is at its limit", wait)
        if tier is Tier.HELL:
            return Outcome(tier, note=why)
        if tier is Tier.HEARTH:       # Heaven has no call count to review
            self.register.spend(pid)
        return Outcome(tier, purpose=pid)

    def conflict(self, fp: str, pid: str, scope: str, reason: str) -> str:
        """Record a refused call and apply its consequence. Returns what changed."""
        fp = fp.lower()
        tier, _ = self.tier_of(fp, pid, scope)
        now = int(self._clock())
        if tier is Tier.HELL:
            if fp in self._s["killed"]:
                return ""
            self._s["killed"][fp] = reason
            self._changed(self._key(fp, ""))
            return "killed"
        k = self._key(fp, pid)
        log = self._s["conflicts"].setdefault(k, [])
        log.append({"at": now, "reason": reason})
        del log[:-50]
        if tier is Tier.HEAVEN:
            del self._s["heaven"][k]
            self._changed(k)
            return "heaven -> hearth"
        self._changed()
        return "recorded for the judges"

    def suspend(self, pid: str, reason: str) -> bool:
        if not self.register.suspend(pid, reason):
            return False
        self._s["suspended"][pid] = reason
        self._changed()
        return True

    # ── judgment ──
    def judge(self, case: Any) -> str:
        """Apply a signed case. Raises StandingError, or returns the new standing."""
        from eth_account import Account
        if not self.judges:
            raise StandingError("no judges are configured")
        if not (isinstance(case, dict) and set(case) == _CASE | {"signatures"}
                and all(isinstance(case[k], str) for k in _CASE - {"issuedAt"})
                and isinstance(case["issuedAt"], int)
                and isinstance(case["signatures"], list)
                and len(case["signatures"]) <= 2 * len(self.judges)):
            raise StandingError("malformed case")
        fp, pid, verdict = case["agent"], case["purpose"], case["verdict"]
        now = int(self._clock())
        if case["audience"] != self.audience:
            raise StandingError("this case was signed for another gateway")
        if verdict not in VERDICTS or not case["reason"].strip():
            raise StandingError("a case needs a known verdict and a reason")
        if not now - CASE_LIFETIME <= case["issuedAt"] <= now + 60:
            raise StandingError("case is out of date")

        voted = set()
        for sig in case["signatures"]:
            try:
                voted.add(Account.recover_message(_message(case),
                                                  signature=sig).lower())
            except Exception:
                continue
        voted &= self.judges
        # Heaven needs everyone; every other judgment needs two thirds.
        need = (len(self.judges) if verdict == "heaven"
                else -(-2 * len(self.judges) // 3))
        if len(voted) < need:
            raise StandingError(f"{verdict} needs {need} of {len(self.judges)} "
                                f"judges; {len(voted)} signed")

        if verdict == "release":
            if pid or fp not in self._s["killed"]:
                raise StandingError("release names a killed agent and no purpose")
        else:
            e = self.register.entries.get(pid)
            if e is None or fp not in e.rec["agents"]:
                raise StandingError("no such workflow")
        k = self._key(fp, pid)
        # Strictly newer, so an old vote cannot be replayed to undo what followed.
        if case["issuedAt"] <= self._s["changed"].get(k, 0):
            raise StandingError("case is older than the workflow's last change")

        if verdict == "release":
            del self._s["killed"][fp]
        elif verdict == "hell":
            self._s["heaven"].pop(k, None)
            self._s["downgraded"][k] = case["reason"]
        elif verdict == "hearth":
            self._s["heaven"].pop(k, None)
            self._s["downgraded"].pop(k, None)
        else:
            if k in self._s["downgraded"]:
                raise StandingError("heaven is granted from hearth, not from hell")
            self._s["heaven"][k] = e.digest
        self._changed(k, at=max(now, case["issuedAt"]))
        return verdict

    # ── for people ──
    def report(self) -> dict[str, Any]:
        flows = []
        for pid, e in self.register.entries.items():
            for fp in e.rec["agents"]:
                k = self._key(fp, pid)
                tier, why = self.tier_of(fp, pid, e.rec["scopes"][0].rstrip("*"))
                flows.append({"agent": fp, "purpose": pid, "tier": tier.value,
                              "why": why, "calls": e.calls,
                              "conflicts": self._s["conflicts"].get(k, [])})
        return {"workflows": flows, "killed": dict(self._s["killed"]),
                "judges": len(self.judges), "saved": bool(self._path)}


def main(argv: Optional[list[str]] = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="python -m trust.standing")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("vote", help="open a case, or add your signature to one")
    v.add_argument("file")
    for opt in ("audience", "agent", "purpose", "reason"):
        v.add_argument("--" + opt, default="")
    v.add_argument("--verdict", choices=VERDICTS)
    a = ap.parse_args(argv)
    key = os.getenv("XCP_JUDGE_KEY", "")
    if not key:
        print("refused: set XCP_JUDGE_KEY to the judge's private key")
        return 1
    if os.path.exists(a.file):
        with open(a.file, encoding="utf-8") as f:
            case = json.load(f)
        if a.verdict and a.verdict != case["verdict"]:
            print(f"refused: this case is for {case['verdict']}")
            return 1
    elif a.verdict and a.agent and a.audience and a.reason:
        case = {"audience": a.audience, "agent": a.agent.lower(),
                "purpose": a.purpose, "verdict": a.verdict, "reason": a.reason,
                "issuedAt": int(time.time())}
    else:
        print("refused: a new case needs --audience, --agent, --verdict and --reason")
        return 1
    # A judge should see what they sign, not only the file name.
    print(json.dumps({k: case[k] for k in sorted(_CASE)}, indent=2))
    with open(a.file, "w", encoding="utf-8") as f:
        json.dump(vote(case, key), f, indent=2)
    print("signed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
