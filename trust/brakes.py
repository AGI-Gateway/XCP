"""
trust.brakes — what stands between a permitted call and its effect.

A mandate, a policy and a tier all answer "may this agent do this?". None of them
answers "how many times?", "how much in total?", "is this the same call again?" or
"has a person looked at this one?". An agent is a loop, so those are the questions
that decide what it costs.

    APPROVALS     a call policy marks for a person waits until one of the
                  operator's approvers signs that exact call. Used once.
    BUDGETS       what each agent has spent in the last 24 hours, against the
                  policy's daily total and the trust lattice's ceiling
    SAFE RETRIES  the same Idempotency-Key runs once; a repeat gets the first
                  answer back
    LOOP BREAKER  the same call over and over, or failure after failure, pauses
                  that agent on that target

`Brakes.start()` applies them in one database transaction just before the call
leaves, so two requests racing each other cannot both spend the last of a budget
or both use one approval.

WHEN THE OUTCOME IS UNKNOWN
---------------------------
A call that timed out may have happened. It keeps its place in the budget, and
its key will not run again: the agent is told to find out what happened. Only a
call that never connected is given back.

LIMITS
------
Budgets count what policy can see: the amount in the call, not the bill. State is
one SQLite file (XCP_BRAKES_DB), shared by the workers of one machine. Replicas on
others would each allow the full budget; trust.shared is for them. Nothing here undoes
a call; it records which action the policy says would.

Status: XCP is a draft proposal.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from collections import OrderedDict, deque
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Iterator, Optional

from protocol.hashing import digest
from protocol.signing import names

DAY = 86400
PENDING_PER_AGENT = 100
MAX_ARGUMENTS = 64 * 1024      # what a person can be asked to read and approve
MAX_ANSWER = 1024 * 1024       # the largest answer kept for a retry
MAX_KEY = 200

_REQUEST = ("audience", "id", "agent", "scope", "target", "arguments", "expiresAt")


class BrakeError(Exception):
    pass


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


# ── approvals: what a person signs ─────────────────────────────────────────

def _message(request: dict[str, Any], verdict: str):
    from eth_account.messages import encode_defunct
    body = {k: request[k] for k in _REQUEST}
    return encode_defunct(text="XCP-Approval-v1:" + digest(
        canonical({**body, "verdict": verdict})))


def sign_approval(request: dict[str, Any], verdict: str, key: str) -> dict[str, str]:
    from protocol.signing import sign as _sign
    if verdict not in ("approve", "refuse"):
        raise BrakeError("verdict must be approve or refuse")
    sig = _sign(_message(request, verdict), key)
    return {"id": request["id"], "verdict": verdict,
            "signature": sig}


# ── the call, and what to do with it ───────────────────────────────────────

@dataclass(frozen=True)
class Charge:
    """One running total this call must fit under."""
    account: str              # what the total is kept against
    amount: int
    currency: str
    limit: int
    label: str                # named in a refusal


@dataclass(frozen=True)
class Call:
    agent: str                # certificate footprint
    scope: str
    target: str
    arguments: Any
    key: str = ""             # Idempotency-Key
    charges: tuple[Charge, ...] = ()
    needs_approval: bool = False
    undo: str = ""

    @property
    def digest(self) -> str:
        return digest(canonical([self.scope, self.target, self.arguments]))


@dataclass
class Stop:
    """Why a call does not go ahead now."""
    status: int
    reason: str
    retry_after: int = 0


@dataclass
class Replay:
    """The answer the first attempt got."""
    status: int
    body: bytes
    media_type: str


_SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY, agent TEXT, digest TEXT, request TEXT, expires INTEGER,
  state TEXT, approver TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS approvals_by_call ON approvals (agent, digest);
CREATE TABLE IF NOT EXISTS keys (
  agent TEXT, key TEXT, digest TEXT, state TEXT, status INTEGER, body BLOB,
  media TEXT, at INTEGER, PRIMARY KEY (agent, key));
CREATE TABLE IF NOT EXISTS spend (
  id INTEGER PRIMARY KEY, call TEXT, agent TEXT, account TEXT, currency TEXT,
  amount INTEGER, at INTEGER);
CREATE INDEX IF NOT EXISTS spend_by_account ON spend (agent, account, currency, at);
CREATE TABLE IF NOT EXISTS calls (
  id TEXT PRIMARY KEY, agent TEXT, scope TEXT, target TEXT, approval TEXT,
  undo TEXT, state TEXT, at INTEGER);
CREATE TABLE IF NOT EXISTS revoked (agent TEXT PRIMARY KEY, at INTEGER);
CREATE TABLE IF NOT EXISTS once (name TEXT PRIMARY KEY, until INTEGER);
"""


class Brakes:
    def __init__(self, *, path: str = "", audience: str = "",
                 approvers: Iterable[str] = (), loop: tuple[int, int] = (20, 60),
                 failures: int = 10, clock: Callable[[], float] = time.time) -> None:
        self.audience, self._clock = audience, clock
        self.approvers = names(approvers, "XCP_APPROVERS")
        self._loop, self._failures = loop, failures
        self._lock = threading.Lock()
        self._recent: OrderedDict[tuple, deque] = OrderedDict()
        self._failed: OrderedDict[tuple, list] = OrderedDict()
        if path:
            # It holds arguments and answers, so it is nobody else's to read.
            os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        self.saved = bool(path)
        self._db = sqlite3.connect(path or ":memory:", check_same_thread=False,
                                   isolation_level=None, timeout=5)
        if path:
            self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(_SCHEMA)
        self._prune()

    def _now(self) -> int:
        return int(self._clock())

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        """One writer at a time, across threads and across worker processes."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    def _prune(self) -> None:
        with self._tx() as db:
            old = self._now() - DAY
            db.execute("DELETE FROM spend WHERE at <= ?", (old,))
            db.execute("DELETE FROM keys WHERE at <= ?", (old,))
            db.execute("DELETE FROM approvals WHERE expires <= ?", (self._now(),))
            db.execute("DELETE FROM calls WHERE at <= ?", (self._now() - 30 * DAY,))
        self._pruned = self._now()

    # ── things that work once ──
    def first(self, name: str, until: int) -> bool:
        """Take a name until then. False if it was taken."""
        with self._tx() as db:
            db.execute("DELETE FROM once WHERE until < ?", (self._now() - 60,))
            return db.execute("INSERT OR IGNORE INTO once VALUES (?,?)",
                              (name, int(until))).rowcount == 1

    # ── the kill switch ──
    def revoke(self, agent: str) -> None:
        """For good: never pruned, so a restart does not let the agent back in."""
        with self._tx() as db:
            db.execute("INSERT OR IGNORE INTO revoked VALUES (?,?)",
                       (agent.lower(), self._now()))

    def is_revoked(self, agent: str) -> bool:
        with self._lock:
            return self._db.execute("SELECT 1 FROM revoked WHERE agent=?",
                                    (agent.lower(),)).fetchone() is not None

    # ── approvals ──
    def approval(self, agent: str, scope: str, target: str, arguments: Any) -> dict:
        """
        Where this exact call stands with the approvers: {id, state}. Files a
        request for them if there is none.
        """
        d = digest(canonical([scope, target, arguments]))
        now = self._now()
        with self._tx() as db:
            row = db.execute(
                "SELECT id, state FROM approvals WHERE agent=? AND digest=? AND "
                "expires>? AND state!='used' ORDER BY expires DESC LIMIT 1",
                (agent, d, now)).fetchone()
            if row:
                return {"id": row[0], "state": row[1]}
            if len(canonical(arguments)) > MAX_ARGUMENTS:
                raise BrakeError("the arguments are too long for a person to approve")
            waiting = db.execute(
                "SELECT COUNT(*) FROM approvals WHERE agent=? AND state='pending' "
                "AND expires>?", (agent, now)).fetchone()[0]
            if waiting >= PENDING_PER_AGENT:
                raise BrakeError("this agent has too many requests waiting already")
            rid = "ap-" + os.urandom(12).hex()
            req = {"audience": self.audience, "id": rid, "agent": agent,
                   "scope": scope, "target": target, "arguments": arguments,
                   "expiresAt": now + DAY}
            db.execute("INSERT INTO approvals VALUES (?,?,?,?,?,'pending','')",
                       (rid, agent, d, canonical(req).decode(), now + DAY))
            return {"id": rid, "state": "pending"}

    def waiting(self) -> list[dict[str, Any]]:
        with self._lock:
            return [json.loads(r[0]) for r in self._db.execute(
                "SELECT request FROM approvals WHERE state='pending' AND expires>? "
                "ORDER BY expires", (self._now(),))]

    def decide(self, answer: Any) -> str:
        """Record an approver's signed verdict on a waiting request."""
        from protocol.signing import signer as _signer
        if not self.approvers:
            raise BrakeError("no approvers are configured")
        if not (isinstance(answer, dict) and all(
                isinstance(answer.get(k), str) for k in ("id", "verdict", "signature"))
                and answer["verdict"] in ("approve", "refuse")):
            raise BrakeError("an answer needs an id, a verdict and a signature")
        with self._tx() as db:
            row = db.execute("SELECT request, state FROM approvals WHERE id=? AND "
                             "expires>?", (answer["id"], self._now())).fetchone()
            if row is None or row[1] != "pending":
                raise BrakeError("no such request is waiting")
            try:
                # Over the stored request, so what was signed is what will run.
                who = _signer(
                    _message(json.loads(row[0]), answer["verdict"]), answer["signature"])
            except Exception:                           # noqa: BLE001
                raise BrakeError("the signature is invalid")
            if who not in self.approvers:
                raise BrakeError("not signed by an approver, or not for this request")
            state = "approved" if answer["verdict"] == "approve" else "refused"
            db.execute("UPDATE approvals SET state=?, approver=? WHERE id=?",
                       (state, who, answer["id"]))
        return state

    # ── retries ──
    def replay(self, call: Call) -> Optional[Stop | Replay]:
        """What an earlier attempt with this key came to. None if there was none."""
        if not call.key:
            return None
        if len(call.key) > MAX_KEY or not call.key.isprintable():
            return Stop(400, f"Idempotency-Key must be 1 to {MAX_KEY} printable characters")
        with self._lock:
            row = self._db.execute(
                "SELECT digest, state, status, body, media FROM keys WHERE agent=? "
                "AND key=? AND at>?", (call.agent, call.key, self._now() - DAY)).fetchone()
        return self._earlier(call, row)

    @staticmethod
    def _earlier(call: Call, row) -> Optional[Stop | Replay]:
        if row is None:
            return None
        if row[0] != call.digest:
            return Stop(422, "this Idempotency-Key was used for a different call")
        if row[1] == "done" and row[3] is not None:
            return Replay(row[2], row[3], row[4])
        if row[1] == "done":
            return Stop(409, "this call already ran; its answer was too large to keep")
        return Stop(409, "an earlier attempt with this key is still running, or its "
                         "outcome is unknown; check what happened before trying again")

    # ── the moment before the call leaves ──
    def start(self, call: Call) -> str | Stop | Replay:
        """Apply every brake at once. Returns an id for finish(), or why not."""
        now = self._now()
        if now - self._pruned > 3600:
            self._prune()
        paused = self._looping(call)
        if paused:
            return paused
        cid = "c-" + os.urandom(12).hex()
        with self._tx() as db:
            if call.key:
                row = db.execute(
                    "SELECT digest, state, status, body, media FROM keys WHERE "
                    "agent=? AND key=? AND at>?",
                    (call.agent, call.key, now - DAY)).fetchone()
                earlier = self._earlier(call, row)
                if earlier is not None:
                    return earlier
            mine: dict[tuple, int] = {}         # by this call's earlier charges
            for c in call.charges:
                spent = db.execute(
                    "SELECT COALESCE(SUM(amount), 0) FROM spend WHERE agent=? AND "
                    "account=? AND currency=? AND at>?",
                    (call.agent, c.account, c.currency, now - DAY)).fetchone()[0]
                own = mine.get((c.account, c.currency), 0)
                mine[c.account, c.currency] = own + c.amount
                if spent + own + c.amount > c.limit:
                    return Stop(403, f"{c.label} is {c.limit} {c.currency} in 24 hours; "
                                     f"{spent} is spent and this call needs {c.amount}")
            approval = ""
            if call.needs_approval:
                row = db.execute(
                    "SELECT id FROM approvals WHERE agent=? AND digest=? AND "
                    "state='approved' AND expires>?",
                    (call.agent, call.digest, now)).fetchone()
                if row is None:
                    return Stop(403, "the approval for this call has already been used")
                approval = row[0]
                db.execute("UPDATE approvals SET state='used' WHERE id=?", row)
            for c in call.charges:
                db.execute("INSERT INTO spend (call, agent, account, currency, amount, "
                           "at) VALUES (?,?,?,?,?,?)",
                           (cid, call.agent, c.account, c.currency, c.amount, now))
            if call.key:
                db.execute("INSERT OR REPLACE INTO keys VALUES (?,?,?,'running',0,NULL,"
                           "'',?)", (call.agent, call.key, call.digest, now))
            if approval or call.charges or call.undo:
                db.execute("INSERT INTO calls VALUES (?,?,?,?,?,?,'running',?)",
                           (cid, call.agent, call.scope, call.target, approval,
                            call.undo, now))
        return cid

    def finish(self, cid: str, call: Call, *, status: int, body: bytes = b"",
               media_type: str = "application/json", sent: bool = True,
               known: bool = True, failed: Optional[bool] = None) -> None:
        """
        Record how it ended. `sent=False`: it never reached the tool, so it is
        given back. `known=False`: it may have happened, so it is not.
        """
        with self._tx() as db:
            if not sent:
                db.execute("DELETE FROM spend WHERE call=?", (cid,))
                db.execute("DELETE FROM keys WHERE agent=? AND key=?",
                           (call.agent, call.key))
                db.execute("UPDATE approvals SET state='approved' WHERE id=(SELECT "
                           "approval FROM calls WHERE id=?) AND state='used'", (cid,))
                db.execute("DELETE FROM calls WHERE id=?", (cid,))
            else:
                state = "done" if known else "unknown"
                db.execute("UPDATE calls SET state=? WHERE id=?", (state, cid))
                if call.key:
                    db.execute("UPDATE keys SET state=?, status=?, body=?, media=? "
                               "WHERE agent=? AND key=?",
                               (state, status, body if len(body) <= MAX_ANSWER else None,
                                media_type, call.agent, call.key))
        self._note_failure(call, failed=failed if failed is not None else (
            not sent or not known or status >= 500 or _is_error(body)))

    # ── loops ──
    def _looping(self, call: Call) -> Optional[Stop]:
        now = self._clock()
        most, window = self._loop
        with self._lock:
            f = self._failed.get((call.agent, call.target))
            if f and f[1] > now:
                return Stop(429, f"{call.target} has failed {f[0]} times in a row for "
                                 "this agent; paused", max(1, int(f[1] - now) + 1))
            if not most:
                return None
            k = (call.agent, call.digest)
            q = self._recent.setdefault(k, deque())
            self._recent.move_to_end(k)
            while q and q[0] <= now - window:
                q.popleft()
            if len(q) >= most:
                return Stop(429, f"the same call was made {most} times in {window} "
                                 "seconds; this looks like a loop",
                            max(1, int(q[0] + window - now) + 1))
            q.append(now)
            while len(self._recent) > 10_000:
                self._recent.popitem(last=False)
        return None

    def _note_failure(self, call: Call, failed: bool) -> None:
        k = (call.agent, call.target)
        with self._lock:
            if not failed:
                self._failed.pop(k, None)
                return
            f = self._failed.setdefault(k, [0, 0.0])
            self._failed.move_to_end(k)
            f[0] += 1
            if self._failures and f[0] >= self._failures:
                f[1] = self._clock() + 60     # then one more try, then again
            while len(self._failed) > 10_000:
                self._failed.popitem(last=False)

    # ── for people ──
    def report(self) -> dict[str, Any]:
        with self._lock:
            since = self._now() - DAY
            spend = self._db.execute(
                "SELECT agent, account, currency, SUM(amount) FROM spend WHERE at>? "
                "GROUP BY agent, account, currency", (since,)).fetchall()
            calls = self._db.execute(
                "SELECT id, agent, scope, target, approval, undo, state, at FROM calls "
                "ORDER BY at DESC, rowid DESC LIMIT 200").fetchall()
        return {"saved": self.saved,
                "spentLast24h": [dict(zip(("agent", "account", "currency", "amount"), r))
                                 for r in spend],
                "calls": [dict(zip(("id", "agent", "scope", "target", "approval",
                                    "undo", "state", "at"), r)) for r in calls]}


def _is_error(body: bytes) -> bool:
    """A tool that reports failure inside a 200, as MCP tools do."""
    if len(body) > 64 * 1024 or b"rror" not in body:
        return False
    try:
        d = json.loads(body)
    except ValueError:
        return False
    if not isinstance(d, dict):
        return False
    r = d.get("result")
    return bool(d.get("error")) or (isinstance(r, dict) and r.get("isError") is True)


def loop_from(text: str) -> tuple[int, int]:
    """XCP_LOOP_LIMIT: `calls,seconds`. 0 turns it off."""
    if text.strip() == "0":
        return (0, 60)
    try:
        most, window = (int(x) for x in (text or "20,60").split(","))
        if most < 2 or not 1 <= window <= 3600:
            raise ValueError
    except ValueError:
        raise BrakeError("XCP_LOOP_LIMIT must be calls,seconds such as 20,60, or 0")
    return most, window


def main(argv: Optional[list[str]] = None) -> int:
    import argparse
    import sys
    ap = argparse.ArgumentParser(prog="python -m trust.brakes")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sign", help="answer one waiting request, using XCP_APPROVER_KEY")
    s.add_argument("file", help="the list from GET /admin/approvals")
    s.add_argument("id")
    s.add_argument("verdict", choices=("approve", "refuse"))
    a = ap.parse_args(argv)
    try:
        key = os.getenv("XCP_APPROVER_KEY", "")
        if not key:
            raise BrakeError("set XCP_APPROVER_KEY to the approver's private key")
        with open(a.file, encoding="utf-8") as f:
            data = json.load(f)
        req = next((r for r in data["waiting"] if r["id"] == a.id), None)
        if req is None:
            raise BrakeError(f"{a.id} is not in that file")
        # What is about to be signed, in full. The answer goes to stdout.
        print(json.dumps(req, indent=2, ensure_ascii=False), file=sys.stderr)
        print(json.dumps(sign_approval(req, a.verdict, key)))
    except (BrakeError, OSError, ValueError, KeyError) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
