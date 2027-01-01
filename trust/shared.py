"""
trust.shared — one memory for several gateways.

Budgets, retries, approvals, limits, sessions and standing each live in one
gateway. Run two and an agent gets both budgets, both rate limits, and a second
chance at whichever one has not heard it was revoked. With XCP_SHARED_STATE they
are kept in one Redis instead:

    SharedBrakes     idempotency keys, budgets, approvals, revocations, loops
    SharedLimiter    each caller's rate and calls in flight
    SharedStanding   kills, judgments, suspensions, calls towards a review
    Sessions         who has an open session

Every decision is one Lua script or one watched transaction, so two gateways
racing each other cannot both spend the last of a budget or both run one key.

WHEN REDIS CANNOT BE REACHED
----------------------------
Calls stop with a 503. Nothing falls back to counting alone, because that is the
moment two gateways would each allow the full amount. XCP_LIMIT_FAIL_OPEN=1
relaxes rate limits only, and then to this process's own count.

A script whose answer was lost is never sent again. It may have run, so the worst
case is a budget that counts a call that did not happen, not the reverse.

LIMITS
------
Redis must not evict (checked at start) and should write to disk: what it loses,
the gateways forget. Clocks come from Redis, so gateways need not agree. The
node-wide ceiling (XCP_GLOBAL_RATE, XCP_GLOBAL_CONCURRENCY) protects one process
and stays with it, as do alerts and the journal. One Redis is for one fleet.

Status: XCP is a draft proposal.
"""

from __future__ import annotations

import copy
import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Any, Callable, Iterable, Optional

from protocol.hashing import digest
from protocol.signing import names
from trustfirewall.limits import Decision, RateLimiter

from .brakes import (DAY, MAX_ANSWER, MAX_ARGUMENTS, MAX_KEY, PENDING_PER_AGENT, BrakeError,
                     Brakes, Call, Replay, Stop, _is_error, _message, canonical)
from .standing import Standing

# One hash slot, so the scripts also work where Redis is clustered.
PREFIX = "{xcp}:"
MONTH = 30 * DAY
#: A slot is given back after this long even if the gateway holding it died.
LEASE = 300
#: Redis scripts count in doubles, which are exact up to here.
EXACT = 2 ** 53 - 1


class SharedStateDown(Exception):
    """Redis did not answer, so nothing that depends on it may go ahead."""


def _h(*parts: str) -> str:
    return digest(canonical(list(parts)))[2:]


def _s(v: Any) -> str:
    return v.decode("utf-8") if isinstance(v, bytes) else ("" if v is None else str(v))


# `now` is the caller's clock in tests and Redis's own otherwise.
_NOW = """
local now = tonumber(ARGV[1])
if not now then local t = redis.call('TIME'); now = tonumber(t[1]) + tonumber(t[2]) / 1e6 end
local sec = math.floor(now)
local P = '{xcp}:'
"""

_START = _NOW + """
local a = cjson.decode(ARGV[2])
local DAY = 86400
-- loops
local f = redis.call('HMGET', KEYS[2], 'n', 'until')
if f[2] and tonumber(f[2]) > now then
  return {'paused', f[1], tostring(math.floor(tonumber(f[2]) - now) + 1)}
end
if a.most > 0 then
  redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', now - a.window)
  if redis.call('ZCARD', KEYS[3]) >= a.most then
    local first = redis.call('ZRANGE', KEYS[3], 0, 0, 'WITHSCORES')
    return {'loop', tostring(math.floor(tonumber(first[2]) + a.window - now) + 1)}
  end
  redis.call('ZADD', KEYS[3], now, a.cid)
  redis.call('EXPIRE', KEYS[3], a.window + 1)
end
-- retries
if a.key then
  local r = redis.call('HMGET', KEYS[1], 'digest', 'state', 'status', 'body', 'media', 'at')
  if r[1] and tonumber(r[6]) > sec - DAY then
    return {'earlier', r[1], r[2], r[3], r[4], r[5]}
  end
end
-- budgets: every one is checked before any is charged
for i, c in ipairs(a.charges) do
  local z, t = P .. 'spend:' .. c.id, P .. 'total:' .. c.id
  local old = redis.call('ZRANGEBYSCORE', z, '-inf', sec - DAY)
  for _, m in ipairs(old) do
    redis.call('DECRBY', t, string.match(m, '%d+$'))
    redis.call('ZREM', z, m)
  end
  if redis.call('ZCARD', z) == 0 then redis.call('DEL', t) end
  local spent = redis.call('GET', t) or '0'
  -- Two charges of one call may share an account, so count the earlier ones.
  local mine = 0
  for j = 1, i - 1 do
    if a.charges[j].id == c.id then mine = mine + tonumber(a.charges[j].amount) end
  end
  if tonumber(spent) + mine + tonumber(c.amount) > tonumber(c.limit) then
    return {'budget', tostring(i), spent}
  end
end
local approval = ''
if a.needs then
  local id = redis.call('GET', KEYS[4])
  local ap = id and redis.call('HMGET', P .. 'approval:' .. id, 'state', 'expires') or {}
  if ap[1] ~= 'approved' or tonumber(ap[2]) <= sec then return {'used'} end
  approval = id
  redis.call('HSET', P .. 'approval:' .. id, 'state', 'used')
end
for i, c in ipairs(a.charges) do
  local z, t = P .. 'spend:' .. c.id, P .. 'total:' .. c.id
  redis.call('ZADD', z, sec, a.cid .. ':' .. i .. ':' .. c.amount)
  redis.call('INCRBY', t, c.amount)
  redis.call('EXPIRE', z, DAY + 60)
  redis.call('EXPIRE', t, DAY + 60)
  redis.call('ZADD', P .. 'accounts', sec, c.name)
end
redis.call('ZREMRANGEBYSCORE', P .. 'accounts', '-inf', sec - DAY)
if a.key then
  redis.call('DEL', KEYS[1])
  redis.call('HSET', KEYS[1], 'digest', a.digest, 'state', 'running', 'status', 0,
             'media', '', 'at', sec, 'call', a.cid)
  redis.call('EXPIRE', KEYS[1], DAY)
end
if approval ~= '' or #a.charges > 0 or a.undo ~= '' then
  local k = P .. 'call:' .. a.cid
  redis.call('HSET', k, 'id', a.cid, 'agent', a.agent, 'scope', a.scope, 'target', a.target,
             'approval', approval, 'undo', a.undo, 'state', 'running', 'at', sec)
  redis.call('EXPIRE', k, 30 * DAY)
  redis.call('ZADD', P .. 'calls', now, a.cid)
  redis.call('ZREMRANGEBYSCORE', P .. 'calls', '-inf', sec - 30 * DAY)
end
return {'go'}
"""

_FINISH = _NOW + """
local a = cjson.decode(ARGV[2])
local k = P .. 'call:' .. a.cid
-- Only what this attempt wrote: its key may have lapsed and been used again.
local mine = a.key and redis.call('HGET', KEYS[1], 'call') == a.cid
if a.sent then
  if redis.call('EXISTS', k) == 1 then redis.call('HSET', k, 'state', a.state) end
  if mine then
    redis.call('HSET', KEYS[1], 'state', a.state, 'status', a.status, 'media', a.media)
    if a.keep then redis.call('HSET', KEYS[1], 'body', ARGV[3]) end
  end
else
  for i, c in ipairs(a.charges) do
    if redis.call('ZREM', P .. 'spend:' .. c.id, a.cid .. ':' .. i .. ':' .. c.amount) == 1 then
      redis.call('DECRBY', P .. 'total:' .. c.id, c.amount)
    end
  end
  if mine then redis.call('DEL', KEYS[1]) end
  local id = redis.call('HGET', k, 'approval')
  if id and id ~= '' and redis.call('HGET', P .. 'approval:' .. id, 'state') == 'used' then
    redis.call('HSET', P .. 'approval:' .. id, 'state', 'approved')
  end
  redis.call('DEL', k)
  redis.call('ZREM', P .. 'calls', a.cid)
end
if a.failed then
  local n = redis.call('HINCRBY', KEYS[2], 'n', 1)
  if a.failures > 0 and n >= a.failures then redis.call('HSET', KEYS[2], 'until', now + 60) end
  redis.call('EXPIRE', KEYS[2], 86400)
else
  redis.call('DEL', KEYS[2])
end
return 1
"""

_APPROVAL = _NOW + """
local id = redis.call('GET', KEYS[1])
if id then
  local r = redis.call('HMGET', P .. 'approval:' .. id, 'state', 'expires')
  if r[1] and r[1] ~= 'used' and tonumber(r[2]) > sec then return {id, r[1]} end
end
if ARGV[2] == '' then return {'long'} end
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', sec)
if redis.call('ZCARD', KEYS[2]) >= tonumber(ARGV[4]) then return {'many'} end
local req = cjson.decode(ARGV[5])
local expires = sec + 86400
-- The request is built here so its expiry is Redis's clock, and kept as text so
-- that what the approver signs is byte for byte what is stored.
local text = ARGV[2] .. string.format('%d', expires) .. ARGV[3]
local k = P .. 'approval:' .. req.id
redis.call('HSET', k, 'request', text, 'state', 'pending', 'expires', expires, 'agent', req.agent)
redis.call('EXPIRE', k, 86460)
redis.call('SET', KEYS[1], req.id, 'EX', 86460)
redis.call('ZADD', KEYS[2], expires, req.id)
redis.call('ZADD', P .. 'pending', expires, req.id)
return {req.id, 'pending'}
"""

_DECIDE = _NOW + """
local r = redis.call('HMGET', KEYS[1], 'state', 'expires', 'agent')
if r[1] ~= 'pending' or tonumber(r[2]) <= sec then return 0 end
redis.call('HSET', KEYS[1], 'state', ARGV[2], 'approver', ARGV[3])
redis.call('ZREM', P .. 'pending', ARGV[4])
redis.call('ZREM', P .. 'waiting:' .. r[3], ARGV[4])
return 1
"""

_RATE = _NOW + """
local rate, burst, cost = tonumber(ARGV[2]), tonumber(ARGV[3]), tonumber(ARGV[4])
local b = redis.call('HMGET', KEYS[1], 'tokens', 'at')
local tokens = tonumber(b[1]) or burst
tokens = math.min(burst, tokens + math.max(0, now - (tonumber(b[2]) or now)) * rate)
local ok = tokens >= cost
if ok then tokens = tokens - cost end
redis.call('HSET', KEYS[1], 'tokens', string.format('%.6f', tokens), 'at',
           string.format('%.6f', now))
redis.call('EXPIRE', KEYS[1], math.ceil(burst / rate) + 1)
if ok then return 0 end
return math.max(1, math.floor((cost - tokens) / rate) + 1)
"""

_HOLD = _NOW + """
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
if redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[2]) then return 0 end
redis.call('ZADD', KEYS[1], now + tonumber(ARGV[3]), ARGV[4])
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[3]) + 1)
return 1
"""


class Store:
    """The connection. `clock` is for tests; without it time is Redis's."""

    def __init__(self, url: str, *, clock: Optional[Callable[[], float]] = None) -> None:
        import redis
        from redis.backoff import NoBackoff
        from redis.retry import Retry
        self._errors = (redis.RedisError, OSError)
        self.watch_error = redis.WatchError
        self.clock, self._down_until = clock, 0.0
        self.r = redis.Redis.from_url(
            url, socket_timeout=2, socket_connect_timeout=1, health_check_interval=15,
            # A lost answer may be to a script that ran; see the module docstring.
            retry=Retry(NoBackoff(), 0), retry_on_timeout=False)
        self._scripts = {n: self.r.register_script(s) for n, s in {
            "start": _START, "finish": _FINISH, "approval": _APPROVAL, "decide": _DECIDE,
            "rate": _RATE, "hold": _HOLD}.items()}

    def check(self) -> list[str]:
        """Raise if Redis is unfit for this. Returns warnings."""
        with self.up():
            policy = _s(self.r.info("memory").get("maxmemory_policy", ""))
            disk = self.r.info("persistence")
        if policy and policy != "noeviction":
            raise ValueError(f"Redis has maxmemory-policy {policy}, so it may drop budgets and "
                             "revocations when full. Set it to noeviction")
        if not disk.get("aof_enabled"):
            return ["Redis is not writing an append-only file, so a Redis restart can forget "
                    "recent budgets, retries and revocations (set appendonly yes)"]
        return []

    @contextmanager
    def up(self):
        # After a failure, say no at once for a second instead of making every caller
        # wait for its own timeout.
        if time.monotonic() < self._down_until:
            raise SharedStateDown("shared state is unavailable")
        try:
            yield self.r
        except self.watch_error:
            raise
        except self._errors as e:
            self._down_until = time.monotonic() + 1
            raise SharedStateDown(f"shared state is unavailable ({type(e).__name__})") from e

    def now(self) -> float:
        if self.clock:
            return self.clock()
        with self.up() as r:
            s, us = r.time()
        return s + us / 1e6

    def first(self, name: str, until: int) -> bool:
        """Take a name until then, for all gateways at once. False if it was taken."""
        left = int(until - self.now()) + 60             # clocks differ a little
        with self.up() as r:
            return left > 0 and bool(r.set(PREFIX + "once:" + name, 1, nx=True, ex=left))

    def run(self, name: str, keys: list[str], *args: Any) -> Any:
        with self.up():
            return self._scripts[name](
                keys=[PREFIX + k for k in keys],
                args=["" if self.clock is None else repr(self.clock()), *args])


class SharedBrakes(Brakes):
    """trust.brakes with its state in Redis. Same rules, same answers."""

    def __init__(self, store: Store, *, audience: str = "", approvers: Iterable[str] = (),
                 loop: tuple[int, int] = (20, 60), failures: int = 10,
                 import_from: str = "") -> None:
        # Not super().__init__: that opens a database this class must never use.
        self.store, self.audience, self.saved = store, audience, True
        self.approvers = names(approvers, "XCP_APPROVERS")
        self._loop, self._failures = loop, failures
        if import_from and os.path.exists(import_from):
            # Moving to shared state must not let revoked agents back in.
            db = sqlite3.connect(f"file:{import_from}?mode=ro", uri=True)
            try:
                for (agent,) in db.execute("SELECT agent FROM revoked").fetchall():
                    self.revoke(agent)
            finally:
                db.close()

    def first(self, name: str, until: int) -> bool:
        return self.store.first(name, until)

    # ── the kill switch ──
    def revoke(self, agent: str) -> None:
        with self.store.up() as r:
            r.hsetnx(PREFIX + "revoked", agent.lower(), int(time.time()))

    def is_revoked(self, agent: str) -> bool:
        with self.store.up() as r:
            return bool(r.hexists(PREFIX + "revoked", agent.lower()))

    # ── approvals ──
    def approval(self, agent: str, scope: str, target: str, arguments: Any) -> dict:
        rid = "ap-" + os.urandom(12).hex()
        req = {"audience": self.audience, "id": rid, "agent": agent, "scope": scope,
               "target": target, "arguments": arguments, "expiresAt": 0}
        # canonical() sorts keys, so the expiry has one place in the text.
        head, tail = "", ""
        if len(canonical(arguments)) <= MAX_ARGUMENTS:
            pieces = [json.dumps(k) + ":" + canonical(req[k]).decode() for k in sorted(req)]
            at = sorted(req).index("expiresAt")
            head = "{" + "".join(p + "," for p in pieces[:at]) + '"expiresAt":'
            tail = "," + ",".join(pieces[at + 1:]) + "}"
        got = self.store.run(
            "approval", ["wanted:" + _h(agent, digest(canonical([scope, target, arguments]))),
                         "waiting:" + agent],
            head, tail, PENDING_PER_AGENT, json.dumps({"id": rid, "agent": agent}))
        if _s(got[0]) == "long":
            raise BrakeError("the arguments are too long for a person to approve")
        if _s(got[0]) == "many":
            raise BrakeError("this agent has too many requests waiting already")
        return {"id": _s(got[0]), "state": _s(got[1])}

    def waiting(self) -> list[dict[str, Any]]:
        now = self.store.now()
        with self.store.up() as r:
            ids = r.zrangebyscore(PREFIX + "pending", f"({now}", "+inf")
            r.zremrangebyscore(PREFIX + "pending", "-inf", now)
            p = r.pipeline(transaction=False)
            for i in ids:
                p.hget(PREFIX + "approval:" + _s(i), "request")
            return [json.loads(t) for t in p.execute() if t]

    def decide(self, answer: Any) -> str:
        from protocol.signing import signer as _signer
        if not self.approvers:
            raise BrakeError("no approvers are configured")
        if not (isinstance(answer, dict) and all(
                isinstance(answer.get(k), str) for k in ("id", "verdict", "signature"))
                and answer["verdict"] in ("approve", "refuse")):
            raise BrakeError("an answer needs an id, a verdict and a signature")
        key = "approval:" + answer["id"]
        with self.store.up() as r:
            text = r.hget(PREFIX + key, "request")
        if text is None:
            raise BrakeError("no such request is waiting")
        try:
            who = _signer(_message(json.loads(text), answer["verdict"]), answer["signature"])
        except Exception:                               # noqa: BLE001
            raise BrakeError("the signature is invalid")
        if who not in self.approvers:
            raise BrakeError("not signed by an approver, or not for this request")
        state = "approved" if answer["verdict"] == "approve" else "refused"
        if not self.store.run("decide", [key], state, who, answer["id"]):
            raise BrakeError("no such request is waiting")
        return state

    # ── retries ──
    @staticmethod
    def _key(call: Call) -> str:
        return "key:" + _h(call.agent, call.key)

    @staticmethod
    def _row(r: list) -> tuple:
        return _s(r[0]), _s(r[1]), int(r[2] or 0), r[3], _s(r[4])

    def replay(self, call: Call) -> Optional[Stop | Replay]:
        if not call.key:
            return None
        if len(call.key) > MAX_KEY or not call.key.isprintable():
            return Stop(400, f"Idempotency-Key must be 1 to {MAX_KEY} printable characters")
        with self.store.up() as r:
            p = r.pipeline(transaction=False)           # one trip, not two
            p.time()
            p.hmget(PREFIX + self._key(call), "digest", "state", "status", "body",
                    "media", "at")
            (now, _), row = p.execute()
        if self.store.clock:
            now = self.store.clock()
        if row[0] is None or int(row[5]) <= int(now) - DAY:
            return None
        return self._earlier(call, self._row(row))

    @staticmethod
    def _charges(call: Call) -> list[dict[str, str]]:
        return [{"id": _h(call.agent, c.account, c.currency), "amount": str(c.amount),
                 "limit": str(min(c.limit, EXACT)),
                 "name": canonical([call.agent, c.account, c.currency]).decode()}
                for c in call.charges]

    def _keys(self, call: Call) -> list[str]:
        return [self._key(call), "failed:" + _h(call.agent, call.target),
                "recent:" + _h(call.agent, call.digest), "wanted:" + _h(call.agent, call.digest)]

    # ── the moment before the call leaves ──
    def start(self, call: Call) -> str | Stop | Replay:
        for c in call.charges:
            if not 0 <= c.amount <= EXACT:
                return Stop(403, f"{c.amount} is not an amount this gateway can count")
        cid = "c-" + os.urandom(12).hex()
        most, window = self._loop
        got = self.store.run("start", self._keys(call), json.dumps({
            "cid": cid, "digest": call.digest, "key": bool(call.key), "agent": call.agent,
            "scope": call.scope, "target": call.target, "undo": call.undo,
            "needs": call.needs_approval, "most": most, "window": window,
            "charges": self._charges(call)}))
        what = _s(got[0])
        if what == "go":
            return cid
        if what == "paused":
            return Stop(429, f"{call.target} has failed {_s(got[1])} times in a row for "
                             "this agent; paused", int(got[2]))
        if what == "loop":
            return Stop(429, f"the same call was made {most} times in {window} seconds; "
                             "this looks like a loop", max(1, int(got[1])))
        if what == "earlier":
            return self._earlier(call, self._row(got[1:] + [None] * (6 - len(got))))
        if what == "budget":
            c = call.charges[int(got[1]) - 1]
            return Stop(403, f"{c.label} is {c.limit} {c.currency} in 24 hours; "
                             f"{_s(got[2])} is spent and this call needs {c.amount}")
        return Stop(403, "the approval for this call has already been used")

    def finish(self, cid: str, call: Call, *, status: int, body: bytes = b"",
               media_type: str = "application/json", sent: bool = True,
               known: bool = True, failed: Optional[bool] = None) -> None:
        if failed is None:
            failed = not sent or not known or status >= 500 or _is_error(body)
        self.store.run("finish", self._keys(call), json.dumps({
            "cid": cid, "key": bool(call.key), "sent": sent, "status": status,
            "state": "done" if known else "unknown", "media": media_type,
            "keep": len(body) <= MAX_ANSWER, "failed": failed, "failures": self._failures,
            "charges": self._charges(call)}), body if len(body) <= MAX_ANSWER else b"")

    # ── for people ──
    def report(self) -> dict[str, Any]:
        since = int(self.store.now()) - DAY
        with self.store.up() as r:
            names = [_s(n) for n in r.zrangebyscore(PREFIX + "accounts", f"({since}", "+inf")]
            p = r.pipeline(transaction=False)
            for n in names:
                p.zrangebyscore(PREFIX + "spend:" + _h(*json.loads(n)), f"({since}", "+inf")
            spent = [sum(int(_s(m).rsplit(":", 1)[1]) for m in ms) for ms in p.execute()]
            for i in r.zrevrange(PREFIX + "calls", 0, 199):
                p.hgetall(PREFIX + "call:" + _s(i))
            calls = [{_s(k): _s(v) for k, v in c.items()} for c in p.execute() if c]
        for c in calls:
            c["at"] = int(c["at"])
        return {"saved": True, "shared": True,
                "spentLast24h": [dict(zip(("agent", "account", "currency"), json.loads(n)),
                                      amount=a) for n, a in zip(names, spent) if a],
                "calls": calls}


class SharedLimiter(RateLimiter):
    """Each caller's allowance counted once for the fleet; the node's own, here."""

    def __init__(self, store: Store, **kw: Any) -> None:
        super().__init__(**kw)
        self.store = store

    @staticmethod
    def _caller(tier: str, agent_key: str) -> str:
        return _h(tier, agent_key or "anonymous")

    def check(self, *, agent_key: str, tier: str = "", method: str = "", scope: str = "",
              body_bytes: int = 0, now: Optional[float] = None) -> Decision:
        a, cost = self.allowance(tier), self.cost_of(method, scope)
        if body_bytes > a.max_body_bytes:
            self._count("body")
            return Decision(False, f"request body exceeds {a.max_body_bytes} bytes for tier "
                                   f"{tier or 'anonymous'}", limit="body", tier=tier, cost=cost)
        try:
            retry = int(self.store.run("rate", ["rate:" + self._caller(tier, agent_key)],
                                       a.refill_per_sec, a.burst, cost))
        except SharedStateDown as e:
            if not self._fail_closed:
                return super().check(agent_key=agent_key, tier=tier, method=method, scope=scope,
                                     body_bytes=body_bytes, now=now)
            return Decision(False, str(e), retry_after=2, limit="global", tier=tier)
        if retry:
            self._count("rate")
            return Decision(False, f"rate limit for tier {tier or 'anonymous'} "
                                   f"({a.rate_per_min}/min)", retry_after=retry, limit="rate",
                            tier=tier, cost=cost)
        with self._lock:
            ok, retry = self._global_bucket.take(
                cost, self._global, time.monotonic() if now is None else now)
        if not ok:
            self._count("global")
            return Decision(False, "node is at capacity", retry_after=retry, limit="global",
                            tier=tier, cost=cost)
        return Decision(True, tier=tier, cost=cost)

    def try_hold(self, *, agent_key: str, tier: str = ""):
        with self._lock:
            if self._global_inflight >= self._global.concurrency:
                self._count("concurrency")
                return None
            self._global_inflight += 1
        key, member = "held:" + self._caller(tier, agent_key), os.urandom(12).hex()
        try:
            ok = self.store.run("hold", [key], self.allowance(tier).concurrency, LEASE, member)
        except SharedStateDown:
            self._let_go()
            if not self._fail_closed:
                return super().try_hold(agent_key=agent_key, tier=tier)
            raise
        if not ok:
            self._let_go()
            self._count("concurrency")
            return None
        return _Lease(self, key, member)

    def _let_go(self) -> None:
        with self._lock:
            self._global_inflight -= 1

    def stats(self) -> dict[str, Any]:
        return {**super().stats(), "shared": True}


class _Lease:
    def __init__(self, limiter: SharedLimiter, key: str, member: str) -> None:
        self._l, self._k, self._m = limiter, key, member

    def __enter__(self) -> "_Lease":
        return self

    def __exit__(self, *exc: Any) -> None:
        self._l._let_go()
        try:
            with self._l.store.up() as r:
                r.zrem(PREFIX + self._k, self._m)
        except SharedStateDown:
            pass                                        # the lease runs out by itself


class Sessions:
    """Open sessions, so an agent that opened one here can be served there."""

    def __init__(self, store: Store) -> None:
        self.store = store

    def put(self, footprint: str, binding: dict[str, Any], ttl: int) -> None:
        with self.store.up() as r:
            r.set(PREFIX + "session:" + _h(footprint), json.dumps(binding), ex=max(1, ttl))

    def get(self, footprint: str) -> Optional[dict[str, Any]]:
        with self.store.up() as r:
            t = r.get(PREFIX + "session:" + _h(footprint))
        return json.loads(t) if t else None

    def drop(self, footprint: str) -> None:
        with self.store.up() as r:
            r.delete(PREFIX + "session:" + _h(footprint))

    # For a session an external verifier vouches for, which is not ours to delete.
    def close(self, key: str, ttl: int) -> None:
        with self.store.up() as r:
            r.set(PREFIX + "closed:" + _h(key), 1, ex=ttl)

    def reopen(self, key: str) -> None:
        with self.store.up() as r:
            r.delete(PREFIX + "closed:" + _h(key))

    def is_closed(self, key: str) -> bool:
        with self.store.up() as r:
            return bool(r.exists(PREFIX + "closed:" + _h(key)))


class SharedStanding(Standing):
    """
    trust.standing with its state in Redis, read before every decision. A decision
    that changes something is made again under WATCH, so none is lost to a race.

    Several threads decide at once, so each decision works on a copy of its own.
    """

    def __init__(self, register, store: Store, *, path: str = "", **kw: Any) -> None:
        super().__init__(register, path=path if path and os.path.exists(path) else "", **kw)
        self._path, self.store = "", store
        self._dirty, self._inside, self._spent = False, False, []
        register.spend = self._spent.append
        self._free: list["SharedStanding"] = []
        with store.up() as r:
            r.setnx(PREFIX + "standing", json.dumps(self._s))

    def _save(self) -> None:
        self._dirty = True

    def _load(self, raw: bytes, counts: dict) -> None:
        self._s = json.loads(raw)
        for pid, e in self.register.entries.items():
            # By digest too: a purpose a person renewed starts its count again.
            e.calls = int(counts.get(f"{pid}@{e.digest}".encode(), 0))
            e.suspended = self._s["suspended"].get(pid, "")
        self._dirty = False
        self._spent.clear()

    def _copy(self) -> "SharedStanding":
        one = copy.copy(self)
        one.register = copy.copy(self.register)
        one.register.entries = {k: copy.copy(e) for k, e in self.register.entries.items()}
        one._lock, one._s, one._spent = threading.RLock(), {}, []
        one.register.spend = one._spent.append
        return one

    def _decide(self, name: str, *args: Any, **kw: Any) -> Any:
        try:
            one = self._free.pop()
        except IndexError:
            one = self._copy()
        one._inside = True
        try:
            return one._decided(getattr(super(SharedStanding, one), name), args, kw)
        finally:
            one._inside = False
            self._free.append(one)

    def _decided(self, method: Callable, args: tuple, kw: dict) -> Any:
        doc, calls = PREFIX + "standing", PREFIX + "purpose-calls"
        with self.store.up() as r:
            p = r.pipeline(transaction=False)
            p.get(doc)
            p.hgetall(calls)
            raw, counts = p.execute()
            if raw is None:
                raise SharedStateDown("shared standing is missing, so kills would be forgotten")
            self._load(raw, counts)
            out = method(*args, **kw)
            if not self._dirty:
                if all(self._count(r, calls, counts, pid) for pid in self._spent):
                    return out
                # Others took the last calls before the review; what now?
                self._load(raw, counts)
                out = method(*args, **kw)
                if not self._dirty:
                    return out
            for _ in range(50):
                with r.pipeline() as p:
                    p.watch(doc)
                    self._load(p.get(doc), counts)
                    out = method(*args, **kw)
                    if not self._dirty:
                        return out
                    p.multi()
                    p.set(doc, json.dumps(self._s))
                    try:
                        p.execute()
                        return out
                    except self.store.watch_error:
                        continue
        raise SharedStateDown("shared standing is changing too fast")

    def _count(self, r, calls: str, counts: dict, pid: str) -> bool:
        """Count one call towards the review; False if there were none left."""
        e = self.register.entries[pid]
        name = f"{pid}@{e.digest}"
        n = r.hincrby(calls, name, 1)
        if n <= e.rec["reviewAfterCalls"]:
            return True
        r.hincrby(calls, name, -1)
        counts[name.encode()] = e.rec["reviewAfterCalls"]
        return False

    def admit(self, *a: Any, **k: Any):
        return self._decide("admit", *a, **k)

    def conflict(self, *a: Any, **k: Any):
        # admit() calls this from inside its own decision.
        if self._inside:
            return super().conflict(*a, **k)
        return self._decide("conflict", *a, **k)

    def suspend(self, *a: Any, **k: Any):
        return self._decide("suspend", *a, **k)

    def judge(self, *a: Any, **k: Any):
        return self._decide("judge", *a, **k)

    def report(self):
        return {**self._decide("report"), "saved": True, "shared": True}
