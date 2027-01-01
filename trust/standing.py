"""
trust.standing — three tiers of workflow, and how work moves between them.

    HELL     penitent. Suspicious by default, killed on its first conflict.
    HEARTH   purgatory. Aligned with the charter through a signed purpose, and
             downgraded only by a consensus of judges.
    HEAVEN   plenary. Granted by every judge, and lost the moment the agent's
             fingerprint is involved in a conflict.

A workflow is one agent (its certificate footprint) working on one purpose. A
call that serves no signed purpose of that agent is that agent's Hell traffic.

STANDING IS REACH
-----------------
Tools and agents are placed in the same three tiers by the operator. A workflow
may serve its own tier or any below it, never one above:

    Hell -> Hell        Hearth -> Hearth, Hell        Heaven -> all three

In a tool chain the source must also stand at or above the destination, so a
trusted agent cannot carry a Hell tool's output up into a Heaven one. A target
nobody placed is Hearth: out of reach for the penitent, and not presumed sacred.

Reach only narrows. Every tier passes the same mandate, policy and argument
checks first, and Heaven grants nothing the mandate did not. A person's
suspension and a cited law stop a call in every tier, Heaven included, because
the charter's fourth commandment has no exception for the trusted.

WHAT COUNTS AS A CONFLICT
-------------------------
A call the mandate, the policy, the argument firewall or a cited law refused.
In Hell it kills all of that agent's Hell traffic at once. There is no setting
that turns this off. In Hearth it is recorded for the judges. In Heaven it
returns the workflow to Hearth, and a fresh unanimous vote is needed to go back.
Trying a target above one's tier is refused and is not a conflict: an agent has
to be able to learn where its reach ends.

A kill stops at Hell on purpose. The request that caused it only NAMES a
footprint, so a kill that reached an agent's Hearth or Heaven work would let an
impostor shut down someone else's trusted workflow with one bad call.

LIMITS
------
Hearth and Heaven need a mandate signed by someone the operator trusts. Heaven also
needs proof on every call: a certificate-bound OAuth token (trust.oauth).
Hell and Hearth are no stronger than the check that a caller owns its footprint,
which the gateway makes only when it terminates TLS itself. Without
XCP_STANDING_STATE, kills and judgments last until restart. Each gateway keeps
its own unless XCP_SHARED_STATE is set (trust.shared). A kill stops the next call,
not one already sent.

    XCP_JUDGE_KEY=0x… python -m trust.standing vote case.json \\
        --audience gw-1 --agent 0x… --purpose invoice-triage \\
        --verdict heaven --reason "90 days clean"

Status: XCP is a draft proposal.
"""

from __future__ import annotations

import functools
import json
import os
import threading
import time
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


RANK = {Tier.HELL: 0, Tier.HEARTH: 1, Tier.HEAVEN: 2}


class Reach:
    """
    Which tier each target stands in. Names look like `tool:server.tool` and
    `agent:did…`; a trailing * matches a prefix and the most specific entry wins.
    """
    DEFAULT = Tier.HEARTH

    def __init__(self, places: Any = None) -> None:
        self._places: dict[str, Tier] = {}
        if places is None:
            return
        if not isinstance(places, dict):
            raise StandingError("the reach list must map targets to tiers")
        for name, tier in places.items():
            if not name.startswith(("tool:", "agent:")) or "*" in name[:-1]:
                raise StandingError(f"reach target {name!r} must start with tool: "
                                    "or agent:, with * only at the end")
            try:
                self._places[name] = Tier(tier)
            except ValueError:
                raise StandingError(f"{name}: {tier!r} is not hell, hearth or heaven")

    def tier_of(self, target: str) -> Tier:
        best, found = (-1, False), self.DEFAULT
        for name, tier in self._places.items():
            wild = name.endswith("*")
            stem = name[:-1] if wild else name
            if target.startswith(stem) if wild else target == stem:
                if (len(stem), not wild) > best:
                    best, found = (len(stem), not wild), tier
        return found

    def refusal(self, tier: Tier, targets: list[str]) -> str:
        """Why this tier may not serve these targets in this order, or ''."""
        at = [(t, self.tier_of(t)) for t in targets]
        for name, stands in at:
            if RANK[stands] > RANK[tier]:
                return (f"{name} stands in {stands.value}, above the reach of "
                        f"{tier.value}")
        for (src, a), (dst, b) in zip(at, at[1:]):
            if RANK[b] > RANK[a]:
                return (f"{src} stands in {a.value} and may not serve {dst} in "
                        f"{b.value}")
        return ""

    def to_dict(self) -> dict[str, str]:
        return {k: v.value for k, v in self._places.items()}


@dataclass
class Outcome:
    tier: Tier
    refusal: str = ""
    purpose: str = ""
    note: str = ""


def _message(case: dict[str, Any]):
    from eth_account.messages import encode_defunct
    from protocol.hashing import digest
    body = {k: case[k] for k in sorted(_CASE)}
    return encode_defunct(text="XCP-Judgment-v1:" + digest(json.dumps(
        body, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")))


def vote(case: dict[str, Any], private_key: str) -> dict[str, Any]:
    """Add one judge's signature to a case."""
    from protocol.signing import sign as _sign
    sig = _sign(_message(case), private_key)
    return {**case, "signatures": [*case.get("signatures", []), sig]}


def _one_at_a_time(method):
    """A decision reads and changes the record as one step, whichever thread asks."""
    @functools.wraps(method)
    def held(self, *args: Any, **kw: Any) -> Any:
        with self._lock:
            return method(self, *args, **kw)
    return held


class Standing:
    def __init__(self, register: Register, *, judges: Iterable[str] = (),
                 audience: str = "", reach: Optional[Reach] = None, path: str = "",
                 clock: Callable[[], float] = time.time) -> None:
        self.register, self.audience = register, audience
        self._lock = threading.RLock()
        self.reach = reach or Reach()
        from protocol.signing import SigningError, address_of, names
        try:
            self.judges = names(judges, "XCP_JUDGES")
        except SigningError as e:
            raise StandingError(str(e))
        if self.judges and len(self.judges) < MIN_JUDGES:
            raise StandingError(f"XCP_JUDGES needs at least {MIN_JUDGES} judges; "
                                "fewer is an opinion, not a consensus")
        # By address: a judge is the same person with and without a post-quantum key.
        signed = {address_of(e.signer) for e in register.entries.values()}
        both = {j for j in self.judges if address_of(j) in signed}
        if both:
            raise StandingError("a judge may not judge purposes they signed: "
                                + ", ".join(sorted(both)))
        self._clock, self._path = clock, path
        self._s: dict[str, Any] = {"killed": {}, "downgraded": {}, "heaven": {},
                                   "suspended": {}, "changed": {}, "conflicts": {}}
        # Set by a gateway with an open door (trust.door): whether a footprint is a
        # certificate for a day. Its kill is held in memory and never written. Strangers
        # can make any number, and one that is stopped can ask for another anyway.
        self.passing: Callable[[str], bool] = lambda fp: False
        self._gone: dict[str, str] = {}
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
    def tier_of(self, fp: str, pid: str, scope: str,
                proven: bool = True) -> tuple[Tier, str]:
        """
        The tier, and for Hell the reason. A workflow the judges freed stands in
        Heaven only while the caller proves it is that workflow; an unproven
        caller is treated as if the vote had not happened.
        """
        why = self.register.check(pid, fp, scope, now=int(self._clock()),
                                  review=False)
        if why:
            return Tier.HELL, why
        k, e = self._key(fp, pid), self.register.entries[pid]
        if k in self._s["downgraded"]:
            return Tier.HELL, f"downgraded by the judges: {self._s['downgraded'][k]}"
        # Bound to the exact record: a purpose edited after the vote is a new one.
        if proven and self._s["heaven"].get(k) == e.digest:
            return Tier.HEAVEN, ""
        if e.calls >= e.rec["reviewAfterCalls"]:
            return Tier.HELL, "purpose is due for human review"
        return Tier.HEARTH, ""

    @_one_at_a_time
    def admit(self, fp: str, pid: str, scope: str,
              targets: list[str], proven: bool = True, signed: bool = True) -> Outcome:
        """
        Decide one call that every authorization check has already allowed.
        `targets` is what the call acts on, in the order data flows. `signed` is
        whether someone the operator trusts signed its mandate. Without that the
        agent may have written its own, and is in Hell whatever purpose it names.
        """
        fp = fp.lower()
        stop = self.register.stopped(fp, pid, scope)
        tier, why = self.tier_of(fp, pid, scope, proven)
        if not signed:
            tier, why = Tier.HELL, "the mandate is not signed by anyone this gateway trusts"
        if stop:
            return Outcome(tier, f"purpose suspended by a person: {stop}")
        killed = self._s["killed"].get(fp) or self._gone.get(fp)
        if tier is Tier.HELL and killed:
            return Outcome(tier, "killed after a conflict: " + killed)
        cite = self.register.forbidden(fp, pid, scope)
        if cite:
            reason = f"{scope} is forbidden under {cite}"
            self.conflict(fp, pid, scope, reason, proven)
            return Outcome(tier, reason)
        beyond = self.reach.refusal(tier, targets)
        if beyond:
            return Outcome(tier, beyond + (f" ({why})" if why else ""))
        if tier is Tier.HELL:
            return Outcome(tier, note=why)
        if tier is Tier.HEARTH:       # Heaven has no call count to review
            self.register.spend(pid)
        return Outcome(tier, purpose=pid)

    @_one_at_a_time
    def conflict(self, fp: str, pid: str, scope: str, reason: str,
                 proven: bool = True) -> str:
        """
        Record a refused call and apply its consequence. Returns what changed.
        An unproven caller cannot cost a workflow its Heaven.
        """
        fp = fp.lower()
        tier, _ = self.tier_of(fp, pid, scope, proven)
        now = int(self._clock())
        if tier is Tier.HELL:
            if fp in self._s["killed"] or fp in self._gone:
                return ""
            if self.passing(fp):
                if len(self._gone) >= 10_000:
                    self._gone = {f: w for f, w in self._gone.items() if self.passing(f)}
                self._gone[fp] = reason
                return "killed"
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

    @_one_at_a_time
    def suspend(self, pid: str, reason: str) -> bool:
        if not self.register.suspend(pid, reason):
            return False
        self._s["suspended"][pid] = reason
        self._changed()
        return True

    @_one_at_a_time
    def add_purpose(self, rec: dict[str, Any], who: str, most: int) -> list[dict[str, Any]]:
        """
        Hold a purpose that an agent's own organisation stands behind (trust.door). Returns
        every such purpose still running. Those the operator signed are never touched.
        """
        from .purpose import _Entry, digest
        now = self._clock()
        old = self.register.entries
        keep = {k: e for k, e in old.items()
                if not e.signer.startswith("https://") or e.rec["notAfter"] > now}
        passing = [e for e in keep.values() if e.signer.startswith("https://")]
        if len(passing) >= most:
            raise StandingError("this gateway holds as many purposes as it will; try later")
        keep[rec["id"]] = _Entry(rec, digest(rec), who)
        self.register.entries = keep
        # An expired certificate never comes back, so what it did need not be kept.
        for k in [k for k in self._s["conflicts"] if (pid := k.partition("|")[2]) in old
                  and pid not in keep]:
            del self._s["conflicts"][k]
        return [*(e.rec for e in passing), rec]

    # ── judgment ──
    @_one_at_a_time
    def judge(self, case: Any) -> str:
        """Apply a signed case. Raises StandingError, or returns the new standing."""
        from protocol.signing import signer as _signer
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
                voted.add(_signer(_message(case), sig))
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
            if pid or not (fp in self._s["killed"] or fp in self._gone):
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
            self._s["killed"].pop(fp, None)
            self._gone.pop(fp, None)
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
    @_one_at_a_time
    def report(self) -> dict[str, Any]:
        flows = []
        for pid, e in self.register.entries.items():
            for fp in e.rec["agents"]:
                k = self._key(fp, pid)
                tier, why = self.tier_of(fp, pid, e.rec["scopes"][0].rstrip("*"))
                flows.append({"agent": fp, "purpose": pid, "tier": tier.value,
                              "why": why, "calls": e.calls,
                              "conflicts": self._s["conflicts"].get(k, [])})
        return {"workflows": flows, "killed": {**self._gone, **self._s["killed"]},
                "reach": self.reach.to_dict(),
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
