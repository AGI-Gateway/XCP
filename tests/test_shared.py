"""
Several gateways counting as one, against a real Redis server.

The rules are trust.brakes' and trust.standing's, so most tests here run the same
steps against the local and the shared version and expect the same answers. The rest
race separate connections, stop Redis, and run two gateway processes.
"""
from __future__ import annotations

import asyncio
import contextlib
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from eth_account import Account                     # noqa: E402

import test_purpose as TP                           # noqa: E402
from protocol import mandate as M                   # noqa: E402
from trust import purpose as P, standing as S       # noqa: E402
from trust.brakes import (Brakes, BrakeError, Call, Charge, Replay, sign_approval)
from trust.shared import (Sessions, SharedBrakes, SharedLimiter, SharedStanding,  # noqa: E402
                          SharedStateDown, Store)

REDIS = shutil.which("redis-server")
APPROVER = "0x" + "55" * 32
SPONSOR = "0x" + "66" * 32
A, B = "0x" + "aa" * 32, "0x" + "bb" * 32


def addr(key):
    return Account.from_key(key).address


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Redis:
    def __init__(self, folder, *extra):
        self.port, self.folder, self.extra = free(), folder, extra
        self.url = f"redis://127.0.0.1:{self.port}/0"
        self.start()

    def start(self):
        self.proc = subprocess.Popen(
            [REDIS, "--port", str(self.port), "--dir", str(self.folder), "--save", "",
             "--appendonly", "yes", "--appendfsync", "always", *self.extra],
            stdout=subprocess.DEVNULL)
        import redis
        for _ in range(200):
            with contextlib.suppress(redis.RedisError):
                redis.Redis(port=self.port).ping()
                return
            time.sleep(0.02)
        raise RuntimeError("redis did not start")

    def stop(self):
        self.proc.kill()
        self.proc.wait()


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    if not REDIS:
        if os.getenv("CI"):
            pytest.fail("redis-server is not installed, so shared state went untested")
        pytest.skip("redis-server is not installed")
    r = Redis(tmp_path_factory.mktemp("redis"))
    yield r
    r.stop()


@pytest.fixture
def url(server):
    import redis
    redis.Redis(port=server.port).flushall()
    return server.url


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


@pytest.fixture(params=["local", "shared"])
def brakes(request, url):
    clock = Clock()

    def make(**kw):
        kw = {"approvers": [addr(APPROVER)], "audience": "gw", **kw}
        b = (Brakes(clock=clock, **kw) if request.param == "local"
             else SharedBrakes(Store(url, clock=clock), **kw))
        b.clock = clock
        return b
    return make


def call(agent=A, amount=0, limit=100, **kw):
    kw.setdefault("arguments", {"n": amount})
    return Call(agent=agent, scope="mcp:tools/pay", target="tool:s.pay", charges=(
        (Charge("day", amount, "USD", limit, "the total"),) if amount else ()), **kw)


# ── the same rules, kept in either place ───────────────────────────────────
def test_a_key_runs_once_and_answers_again(brakes):
    b = brakes()
    c = call(key="k")
    assert b.replay(c) is None
    cid = b.start(c)
    assert b.start(c).status == 409 and b.replay(c).status == 409
    b.finish(cid, c, status=201, body=b"\x00\xffok", media_type="x/y")
    assert b.start(c) == b.replay(c) == Replay(201, b"\x00\xffok", "x/y")
    assert b.replay(call(key="k", arguments={"n": 2})).status == 422
    assert b.replay(call(key="k", agent=B)) is None
    assert b.replay(call(key="x" * 201)).status == 400
    b.clock.t += 86401
    assert b.replay(c) is None and isinstance(b.start(c), str)


def test_a_name_is_taken_once_until_its_time(brakes):
    b = brakes()
    with ThreadPoolExecutor(8) as pool:
        until = int(b.clock.t) + 120
        assert sum(pool.map(lambda _: b.first("ticket|x", until), range(24))) == 1
    b.clock.t += 121                        # a clock a little ahead does not let it through
    assert not b.first("ticket|x", until)
    assert b.first("ticket|y", int(b.clock.t) + 1)


def test_a_call_that_never_left_is_given_back_and_a_lost_one_is_not(brakes):
    b = brakes()
    c = call(key="k", amount=60)
    b.finish(b.start(c), c, status=502, sent=False)
    assert b.replay(c) is None
    cid = b.start(c)
    assert isinstance(cid, str), "the budget was given back"
    b.finish(cid, c, status=504, known=False)
    assert b.replay(c).status == 409
    assert b.start(call(amount=60, key="k2")).status == 403


def test_budgets_add_up_and_roll_off(brakes):
    b = brakes()
    for i in range(2):
        assert isinstance(b.start(call(amount=50, arguments=i)), str)
    stop = b.start(call(amount=1))
    assert stop.status == 403 and "100 is spent and this call needs 1" in stop.reason
    assert isinstance(b.start(call(amount=50, agent=B)), str)
    two = Call(agent=B, scope="s", target="t", arguments=9, charges=(
        Charge("day", 30, "USD", 100, "a"), Charge("day", 30, "USD", 100, "b")))
    assert b.start(two).status == 403, "two charges on one account add up"
    assert {(r["agent"], r["amount"]) for r in b.report()["spentLast24h"]} == {(A, 100), (B, 50)}
    b.clock.t += 86400
    assert isinstance(b.start(call(amount=100)), str)


def test_an_approval_is_signed_used_once_and_handed_back(brakes):
    b = brakes()
    ask = lambda n=1: b.approval(A, "mcp:tools/pay", "tool:s.pay", {"n": n, "é": "\"\\\n"})  # noqa: E731
    got = ask()
    assert got["state"] == "pending" and ask() == got
    req, = b.waiting()
    assert req["arguments"] == {"n": 1, "é": "\"\\\n"} and req["expiresAt"] == b.clock.t + 86400
    with pytest.raises(BrakeError, match="not signed by an approver"):
        b.decide(sign_approval(req, "approve", SPONSOR))
    with pytest.raises(BrakeError, match="not signed by an approver"):
        b.decide({**sign_approval(req, "refuse", APPROVER), "verdict": "approve"})
    assert b.decide(sign_approval(req, "approve", APPROVER)) == "approved"
    with pytest.raises(BrakeError, match="no such request"):
        b.decide(sign_approval(req, "refuse", APPROVER))
    assert not b.waiting()
    c = call(arguments=req["arguments"], needs_approval=True)
    b.finish(b.start(c), c, status=502, sent=False)
    assert isinstance(b.start(c), str), "it was handed back"
    assert "already been used" in b.start(c).reason
    assert ask()["id"] != got["id"], "the next one needs a new approval"
    b.clock.t += 86401
    assert not b.waiting()


def test_an_agent_cannot_flood_the_approvers(brakes):
    b = brakes()
    for i in range(100):
        b.approval(A, "s", "t", i)
    with pytest.raises(BrakeError, match="too many"):
        b.approval(A, "s", "t", 100)
    with pytest.raises(BrakeError, match="too long"):
        b.approval(B, "s", "t", "x" * 70_000)
    assert b.approval(B, "s", "t", 1)["state"] == "pending"


def test_loops_and_failures_pause_an_agent(brakes):
    b = brakes(loop=(3, 60), failures=2)
    for _ in range(3):
        c = call()
        b.finish(b.start(c), c, status=200)
        b.clock.t += 1
    stop = b.start(call())
    assert stop.status == 429 and "looks like a loop" in stop.reason and stop.retry_after == 58
    b.clock.t += 60
    for _ in range(2):
        b.finish(b.start(c), c, status=500)
    stop = b.start(call(arguments=5))
    assert stop.status == 429 and "failed 2 times" in stop.reason
    b.clock.t += 61
    cid = b.start(call(arguments=5))
    b.finish(cid, call(arguments=5), status=200)
    assert isinstance(b.start(call(arguments=6)), str)


def test_the_report_lists_calls_that_mattered(brakes):
    b = brakes()
    c = call(amount=5, undo="mcp:tools/refund")
    b.finish(b.start(c), c, status=200)
    row, = b.report()["calls"]
    assert (row["undo"], row["state"], row["agent"], row["at"]) == (
        "mcp:tools/refund", "done", A, int(b.clock.t))


# ── races between gateways ─────────────────────────────────────────────────
def test_only_one_of_many_gateways_runs_a_key_or_spends_the_last(url):
    gates = [SharedBrakes(Store(url)) for _ in range(12)]
    with ThreadPoolExecutor(12) as pool:
        ran = list(pool.map(lambda b: b.start(call(key="k")), gates))
        assert sum(isinstance(r, str) for r in ran) == 1
        spent = list(pool.map(lambda x: x[1].start(call(amount=30, arguments=x[0])),
                              enumerate(gates)))
        assert sum(isinstance(r, str) for r in spent) == 3, "100 buys three 30s"


def test_a_late_finish_cannot_touch_a_newer_attempt(url):
    b = SharedBrakes(Store(url, clock=(clock := Clock())))
    c = call(key="k")
    old = b.start(c)
    clock.t += 86401
    new = b.start(c)
    b.finish(old, c, status=200, body=b"old")
    assert b.replay(c).status == 409
    b.finish(old, c, status=502, sent=False)
    assert b.replay(c).status == 409
    b.finish(new, c, status=200, body=b"new")
    assert b.replay(c).body == b"new"


def test_an_amount_redis_cannot_count_is_refused(url):
    b = SharedBrakes(Store(url))
    assert b.start(call(amount=2 ** 60, limit=2 ** 62)).status == 403
    assert b.start(call(amount=-5)).status == 403, "a refund is not a way to earn budget"
    big = 2 ** 52
    assert isinstance(b.start(call(amount=big, limit=2 ** 62)), str)
    assert b.start(call(amount=big, limit=2 ** 62, arguments=2)).status == 403


def test_revoked_agents_are_brought_along(url, tmp_path):
    old = Brakes(path=str(tmp_path / "b.db"))
    old.revoke(A)
    SharedBrakes(Store(url), import_from=str(tmp_path / "b.db"))
    other = SharedBrakes(Store(url))
    assert other.is_revoked(A.upper().replace("0X", "0x")) and not other.is_revoked(B)


def test_a_registry_session_closed_on_one_gateway_is_closed_on_the_other(url):
    one, two = Sessions(Store(url)), Sessions(Store(url))
    one.close(A, 60)
    assert two.is_closed(A) and not two.is_closed(B)
    two.reopen(A)
    assert not one.is_closed(A)


def test_limits_are_one_count_for_the_fleet(url):
    one, two = (SharedLimiter(Store(url)) for _ in range(2))
    ask = lambda l, k="k": l.check(agent_key=k, tier="A0xH0", method="tools/call")  # noqa: E731
    assert [ask(l).allowed for l in (one, two) * 4] == [True] * 6 + [False] * 2
    d = ask(two)
    assert d.limit == "rate" and 1 <= d.retry_after <= 6
    assert ask(one, "someone else").allowed
    a, b = one.try_hold(agent_key="k", tier="A0xH0"), two.try_hold(agent_key="k", tier="A0xH0")
    assert a and b and one.try_hold(agent_key="k", tier="A0xH0") is None
    a.__exit__()
    assert two.try_hold(agent_key="k", tier="A0xH0")
    assert one.stats()["globalInflight"] == 0


def test_a_dead_gateway_gives_its_slots_back(url):
    clock = Clock()
    lim = SharedLimiter(Store(url, clock=clock))
    assert lim.try_hold(agent_key="k") and lim.try_hold(agent_key="k") is None
    clock.t += 301
    assert lim.try_hold(agent_key="k")


# ── standing ───────────────────────────────────────────────────────────────
@pytest.fixture
def pair(url):
    def make(**over):
        reg = P.Register.load([P.sign(TP.record(**over), TP.KEY)], [TP.HUMAN])
        return SharedStanding(reg, Store(url), judges=TP.PANEL, audience="gw",
                              reach=S.Reach(TP.REACH))
    return make


def test_a_kill_on_one_gateway_holds_on_the_other(pair):
    one, two = pair(), pair()
    ok = lambda s, pid=TP.PID, t=TP.LOW: s.admit(TP.FP, pid, TP.GOOD, [t]).refusal  # noqa: E731
    assert not ok(two, "")
    assert one.conflict(TP.FP, "", TP.GOOD, "refused") == "killed"
    assert "killed after a conflict" in ok(two, "")
    assert not ok(two), "a kill stops at Hell"
    assert two.judge(TP.case("release", 2, pid="")) == "release"
    assert not ok(one, "")


def test_votes_suspensions_and_review_counts_are_shared(pair):
    one, two = pair(), pair()
    assert one.judge(TP.case("heaven", 3)) == "heaven"
    assert two.admit(TP.FP, TP.PID, TP.GOOD, [TP.HIGH]).tier is S.Tier.HEAVEN
    with pytest.raises(S.StandingError, match="older"):
        two.judge(TP.case("heaven", 3))
    assert two.conflict(TP.FP, TP.PID, TP.GOOD, "x") == "heaven -> hearth"
    for s in (one, two, one):
        assert s.admit(TP.FP, TP.PID, TP.GOOD, [TP.MID]).tier is S.Tier.HEARTH
    assert "due for human review" in two.admit(TP.FP, TP.PID, TP.GOOD, [TP.MID]).refusal
    assert pair(statement="renewed").admit(TP.FP, TP.PID, TP.GOOD, [TP.MID]).tier is S.Tier.HEARTH
    assert one.suspend(TP.PID, "stop")
    assert "stop" in two.admit(TP.FP, TP.PID, TP.GOOD, [TP.LOW]).refusal
    assert one.report()["shared"] and one.report()["workflows"][0]["conflicts"]


def test_no_conflict_is_lost_when_gateways_race(pair):
    gates = [pair() for _ in range(8)]
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda x: x[1].conflict(TP.FP, TP.PID, TP.GOOD, str(x[0])),
                      enumerate(gates)))
    got = gates[0].report()["workflows"][0]["conflicts"]
    assert sorted(c["reason"] for c in got) == list("01234567")


def test_one_gateway_decides_on_many_threads(pair):
    gate, go = pair(), threading.Barrier(8)

    def refused(i):
        go.wait()
        return gate.conflict(TP.FP, TP.PID, TP.GOOD, str(i))

    def asked(_):
        go.wait()
        return gate.admit(TP.FP, TP.PID, TP.GOOD, [TP.MID]).refusal
    with ThreadPoolExecutor(8) as pool:
        assert list(pool.map(refused, range(8))) == ["recorded for the judges"] * 8
        got = list(pool.map(asked, range(8)))
    assert got.count("") == 3, "three calls are allowed before a person looks"
    flow = gate.report()["workflows"][0]
    assert len(flow["conflicts"]) == 8 and flow["calls"] == 3


@contextlib.contextmanager
def far(port, delay):
    """The same Redis, `delay` seconds away."""
    async def run(ready, stop):
        async def pipe(a, b, wait):
            with contextlib.suppress(OSError):
                while x := await a.read(65536):
                    await asyncio.sleep(wait)
                    b.write(x)
            b.close()

        async def one(r, w):
            r2, w2 = await asyncio.open_connection("127.0.0.1", port)
            await asyncio.gather(pipe(r, w2, delay), pipe(r2, w, 0))
        s = await asyncio.start_server(one, "127.0.0.1", 0)
        ready.append((asyncio.get_running_loop(), s.sockets[0].getsockname()[1]))
        await stop.wait()
    ready, stop = [], asyncio.Event()
    t = threading.Thread(target=lambda: asyncio.run(run(ready, stop)), daemon=True)
    t.start()
    while not ready:
        time.sleep(0.01)
    yield f"redis://127.0.0.1:{ready[0][1]}/0"
    ready[0][0].call_soon_threadsafe(stop.set)
    t.join(5)


def test_a_distant_redis_delays_an_agent_and_not_the_others(url, server):
    with tool() as (up, calls), far(server.port, 0.15) as there, service(
            XCP_SHARED_STATE=there, XCP_UPSTREAMS=json.dumps({"s": up}), XCP_LOOP_LIMIT="0", XCP_RATE_LIMIT="0",
            XCP_MANDATE_SIGNERS=addr(SPONSOR)) as base:
        agents = [f"0x{i:064x}" for i in range(1, 13)]

        def go(fp):
            httpx.post(base + "/v1/session/open", timeout=30, json={
                "footprint": fp, "agentId": 7, "tier": "A1xH1"})
            t = time.time()
            r = httpx.post(base + "/v1/a2t/call", timeout=30, headers={
                "xcp-agent-identity": f"7;8453;{fp}", "xcp-mandate": json.dumps(M.sign(
                    SPONSOR, agent=fp, scope=["mcp:tools/*"],
                    not_after=int(time.time()) + 600, mandate_id="m"))},
                json={"server": "s", "tool": "read"})
            return r.status_code, time.time() - t
        alone = go("0x" + "ee" * 32)
        t = time.time()
        with ThreadPoolExecutor(12) as pool:
            got = list(pool.map(go, agents))
        assert {c for c, _ in got} == {200} == {alone[0]} and len(calls) == 13
        # In a queue the twelve would take twelve times as long as one.
        assert time.time() - t < 4 * alone[1], (time.time() - t, alone)


def test_an_agent_that_hangs_up_is_not_charged_for_a_call_not_made():
    code = '''
import asyncio, threading, time
from core.gateway import xcp_gateway as g
from concurrent.futures import ThreadPoolExecutor
g._POOL = ThreadPoolExecutor(1)
undone, ran = [], []
def step(n):
    time.sleep(0.2); ran.append(n); return n
async def main():
    a = asyncio.create_task(g._off(step, "a", undo=undone.append))
    b = asyncio.create_task(g._off(step, "b", undo=undone.append))   # still in the queue
    c = asyncio.create_task(g._off(step, "c", undo=undone.append))
    await asyncio.sleep(0.05)
    a.cancel(); b.cancel()
    assert await c == "c"
    for t in (a, b):
        try: await t
        except asyncio.CancelledError: continue
        raise SystemExit("not cancelled")
    await asyncio.sleep(0.1)
asyncio.run(main())
assert ran == ["a", "b", "c"] and undone == ["a", "b"], (ran, undone)
'''
    clean = {k: v for k, v in os.environ.items() if not k.startswith("XCP_")}
    r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True,
                       env={**clean, "PYTHONPATH": str(ROOT)})
    assert r.returncode == 0, r.stdout + r.stderr


# ── when Redis is wrong or gone ────────────────────────────────────────────
def test_nothing_is_decided_without_redis(server, url, pair):
    b, lim, st = SharedBrakes(Store(url)), SharedLimiter(Store(url)), pair()
    loose, ses = SharedLimiter(Store(url), fail_closed=False), Sessions(Store(url))
    held = lim.try_hold(agent_key="k")
    b.revoke(A)
    server.stop()
    try:
        for f in (lambda: b.start(call(key="k")), lambda: b.replay(call(key="k")),
                  lambda: b.is_revoked(A), lambda: ses.get(A), lambda: b.waiting(),
                  lambda: st.admit(TP.FP, "", TP.GOOD, [TP.LOW]),
                  lambda: lim.try_hold(agent_key="k")):
            with pytest.raises(SharedStateDown):
                f()
        assert not lim.check(agent_key="k", method="tools/call").allowed
        held.__exit__()                                 # must not raise
        assert [loose.check(agent_key="k", method="tools/call").allowed
                for _ in range(3)] == [True, True, False], "its own count, not no count"
    finally:
        server.start()
    time.sleep(1.1)
    assert b.is_revoked(A), "it was on disk"


def test_a_redis_that_may_forget_is_refused(tmp_path, server):
    r = Redis(tmp_path, "--maxmemory", "50mb", "--maxmemory-policy", "allkeys-lru")
    try:
        with pytest.raises(ValueError, match="noeviction"):
            Store(r.url).check()
    finally:
        r.stop()
    assert Store(server.url).check() == []


# ── two gateway processes ──────────────────────────────────────────────────
@contextlib.contextmanager
def tool():
    class Tool(http.server.BaseHTTPRequestHandler):
        calls: list = []

        def do_POST(self):
            said = self.rfile.read(int(self.headers["content-length"]))
            if json.loads(said)["method"] == "tools/call":  # not when asked what it speaks
                Tool.calls.append(said)
                time.sleep(0.3)
            out = json.dumps({"result": {"n": len(Tool.calls)}}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Tool)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_port}/mcp", Tool.calls
    s.shutdown()


@contextlib.contextmanager
def service(role="gateway", **env):
    port = free()
    clean = {k: v for k, v in os.environ.items() if not k.startswith("XCP_")}
    p = subprocess.Popen(["sh", str(ROOT / "entrypoint.sh")], cwd=ROOT, text=True,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         env={**clean, "ROLE": role, "HOST": "127.0.0.1", "PORT": str(port),
                              "PYTHONPATH": str(ROOT), "XCP_ADMIN_TOKEN": "t", **env})
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(200):
            with contextlib.suppress(httpx.TransportError):
                httpx.get(base + "/health")
                break
            if p.poll() is not None:
                raise RuntimeError(p.stdout.read())
            time.sleep(0.05)
        yield base
    finally:
        p.kill()
        p.wait()


def test_two_gateways_are_one_to_an_agent(url, server, tmp_path):
    policy = tmp_path / "policy.txt"
    policy.write_text("* MAY mcp:tools/pay up to 60 USD in cents and 100 per day [reversible]\n"
                      "* MAY mcp:tools/read [reversible]\n")
    head = lambda fp, scope="mcp:tools/*": {  # noqa: E731
        "xcp-agent-identity": f"7;8453;{fp}", "xcp-mandate": json.dumps(M.sign(
            SPONSOR, agent=fp, scope=[scope], not_after=int(time.time()) + 600, mandate_id="m"))}
    with tool() as (up, calls):
        env = {"XCP_SHARED_STATE": url, "XCP_UPSTREAMS": json.dumps({"s": up}),
               "XCP_POLICY": str(policy), "XCP_MANDATE_SIGNERS": addr(SPONSOR),
               "XCP_REGISTRAR": "mtls", "XCP_CLIENT_CA_BUNDLE": str(policy)}
        with service(XCP_REPLICA_ID="0", XCP_JOURNAL=str(tmp_path / "0"), **env) as one, \
                service(XCP_REPLICA_ID="1", XCP_JOURNAL=str(tmp_path / "1"), **env) as two:
            opened = httpx.post(one + "/v1/session/open", json={
                "footprint": A, "agentId": 7, "tier": "A1xH1"})
            assert opened.status_code == 200, opened.text

            def go(base, name="read", args=None, **h):
                return httpx.post(base + "/v1/a2t/call", headers={**head(A), **h}, json={
                    "server": "s", "tool": name, "arguments": args or {}})
            # Both at once with one key: the tool hears it once.
            with ThreadPoolExecutor(2) as pool:
                rs = list(pool.map(lambda b: go(b, **{"idempotency-key": "k"}), (one, two)))
            assert sorted(r.status_code for r in rs) == [200, 409], [r.text for r in rs]
            assert len(calls) == 1
            again = go(two, **{"idempotency-key": "k"})
            assert again.headers["idempotent-replayed"] == "true" and len(calls) == 1
            # One budget.
            assert go(one, "pay", {"cents": 60}).status_code == 200
            r = go(two, "pay", {"cents": 60, "x": 1})
            assert r.status_code == 403 and "60 is spent" in r.text, r.text
            # Closed on one, over on both, until it is opened again.
            assert httpx.post(one + "/v1/session/close", headers=head(A)).status_code == 200
            import redis
            db = redis.Redis(port=server.port)
            for base in (one, two):
                db.delete("-", *db.keys("{xcp}:rate:*"))     # without one it is a stranger
                assert go(base).status_code == 401
            db.delete("-", *db.keys("{xcp}:rate:*"))
            assert httpx.post(two + "/v1/session/open", json={
                "footprint": A, "agentId": 7, "tier": "A1xH1"}).status_code == 200
            assert go(one).status_code == 200
            # One kill switch, in any spelling, and no way back in.
            # Strangers here use up their allowance first. It must not stop this.
            while httpx.post(one + "/v1/session/close").status_code != 429:
                pass
            assert httpx.post(one + "/admin/revoke", json={"footprint": A},
                              headers={"authorization": "Bearer guess"}).status_code == 429
            r = httpx.post(one + "/admin/revoke", json={"footprint": A[2:].upper()},
                           headers={"authorization": "Bearer t"})
            assert r.json()["permanent"] is True
            db.delete("-", *db.keys("{xcp}:rate:*"))
            assert go(two).status_code == 401
            assert httpx.post(two + "/v1/session/open", json={
                "footprint": A, "agentId": 7}).status_code == 403
            # No Redis, no calls.
            httpx.post(one + "/v1/session/open", json={"footprint": B, "agentId": 7})
            n = len(calls)
            server.stop()
            try:
                r = httpx.post(one + "/v1/a2t/call", headers=head(B),
                               json={"server": "s", "tool": "read"})
                assert r.status_code in (429, 503) and len(calls) == n, r.text
                assert httpx.get(one + "/health").status_code == 200
            finally:
                server.start()
    names = {json.loads(line)["gateway"] for f in "01"
             for line in (tmp_path / f).read_text().splitlines()}
    assert names == {"gw-local/0", "gw-local/1"}


def test_a_revocation_told_to_one_verifier_reaches_the_other(url):
    admin = {"headers": {"authorization": "Bearer t"}}
    with service("verifier", XCP_SHARED_STATE=url) as one, \
            service("verifier", XCP_SHARED_STATE=url) as two:
        for v in (one, two):
            r = httpx.post(v + "/admin/bind", json={"footprint": A, "agentId": 1}, **admin)
            assert httpx.post(v + "/verify", json={"footprint": A}).json()["valid"], r.text
        httpx.post(one + "/admin/revoke/" + A, **admin)
        assert not httpx.post(two + "/verify", json={"footprint": A}).json()["valid"]


@pytest.mark.parametrize("bad,why", [
    ("redis://127.0.0.1:1/0", "unusable"), ("nonsense://x", "unusable")])
def test_a_gateway_will_not_start_on_shared_state_it_cannot_use(bad, why):
    with pytest.raises(RuntimeError, match=why):
        with service(XCP_SHARED_STATE=bad):
            pass


def test_production_wants_an_encrypted_connection(url):
    with pytest.raises(RuntimeError, match="rediss://"):
        with service(XCP_SHARED_STATE=url, XCP_PROFILE="production"):
            pass


# ── slow callers ───────────────────────────────────────────────────────────
def trickle(base, first, more, every=0.2, limit=8.0):
    """Send slowly until the server gives up. Returns (seconds, what it said)."""
    c = socket.create_connection(("127.0.0.1", int(base.rsplit(":", 1)[1])))
    c.settimeout(every)
    t0 = time.time()
    c.sendall(first)
    said = b""
    while time.time() - t0 < limit:
        try:
            got = c.recv(4096)
            if not got:
                break
            said += got
        except TimeoutError:
            with contextlib.suppress(OSError):
                c.sendall(more)
        except OSError:
            break
    c.close()
    return time.time() - t0, said


@pytest.mark.parametrize("role,path", [("gateway", "/v1/session/open"), ("server", "/mcp"),
                                       ("verifier", "/verify")])
def test_a_slow_upload_is_cut_off(role, path):
    with service(role, XCP_HEADER_TIMEOUT="1", XCP_BODY_TIMEOUT="1.5") as base:
        post = f"POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 5000\r\n"
        with ThreadPoolExecutor(5) as pool:
            jobs = [pool.submit(trickle, base, *a) for a in (
                (b"", b""), (b"GET /health HT", b""), (post.encode(), b"X-A: b\r\n"),
                ((post + "\r\n{").encode(), b" "),
                (b"GET /health HTTP/1.1\r\nHost: x\r\n\r\nGET /he", b"a"))]
            # The server still answers everyone else meanwhile.
            time.sleep(0.5)
            assert httpx.get(base + "/health").status_code == 200
            got = [j.result() for j in jobs]
        for (took, said), least in zip(got, (0.9, 0.9, 0.9, 1.4, 0.9)):
            assert least <= took < 4, (took, said)
            assert b"408" in said, said
        assert b"did not arrive in 1.5 seconds" in got[3][1]
        assert b"200 OK" in got[4][1]


def test_an_ordinary_connection_is_left_alone():
    with service(XCP_HEADER_TIMEOUT="0.5", XCP_BODY_TIMEOUT="0.5") as base:
        with httpx.Client(base_url=base) as c:
            for _ in range(4):
                assert c.get("/health").status_code == 200
                time.sleep(0.3)


def held(base, n, host="127.0.0.1", tls=None):
    """Open n connections and say how many the server kept."""
    port, kept = int(base.rsplit(":", 1)[1]), []
    for i in range(n):
        c = socket.create_connection(("127.0.0.1", port), 5, source_address=(host, 0))
        try:
            c = tls.wrap_socket(c, server_hostname="localhost") if tls else c
            c.settimeout(0.3)
            if c.recv(100):                             # a 503 at once
                c.close()
                continue
        except TimeoutError:
            kept.append(c)
        except OSError:
            pass
        else:
            c.close()
    return kept


def let_go(conns):
    for c in conns:
        c.close()
    time.sleep(0.3)


def check_connection_limits(base, tls=None):
    mine = held(base, 6, tls=tls)
    assert len(mine) == 4, "one address keeps four"
    others = held(base, 6, "127.0.0.2", tls) + held(base, 6, "127.0.0.3", tls)
    assert len(others) == 6, "ten in all"
    let_go(others[:2])
    assert len(held(base, 1, tls=tls)) == 0, "still full for this address"
    let_go(mine[:1] + others[2:])
    again = held(base, 3, tls=tls)
    assert len(again) == 1, "one place came back"
    let_go(mine + again)
    assert len(done := held(base, 4, tls=tls)) == 4, "none was lost"
    let_go(done)


LIMITS = {"XCP_MAX_CONNECTIONS_PER_ADDRESS": "4", "XCP_MAX_CONNECTIONS": "10",
          "XCP_HEADER_TIMEOUT": "60"}


def test_one_address_cannot_hold_every_connection():
    with service(**LIMITS) as base:
        time.sleep(0.3)
        check_connection_limits(base)


@pytest.mark.parametrize("script", ["core/gateway-ts/gateway.mjs", "impl/node/server.mjs"])
def test_nor_on_a_node_gateway(script):
    from test_hardening import NODE, node_gateway
    if not NODE:
        pytest.skip("node, or `npm ci` in core/gateway-ts, is missing")
    with node_gateway(script, **LIMITS) as (base, _):
        time.sleep(0.3)
        check_connection_limits(base)


@contextlib.contextmanager
def over_tls(tmp_path, **env):
    import ssl
    log = open(tmp_path / "log", "w+")
    import test_oauth as T
    ca = T.cert("ca", ca=True)
    T.write(tmp_path, "ca", ca), T.write(tmp_path, "server", T.cert("localhost", ca))
    port = free()
    p = subprocess.Popen(
        ["sh", str(ROOT / "entrypoint.sh")], cwd=ROOT, stdout=log, stderr=log,
        env={**os.environ, **LIMITS, "ROLE": "gateway", "HOST": "127.0.0.1", "PORT": str(port),
             "PYTHONPATH": str(ROOT), "XCP_TLS_CERT": str(tmp_path / "server.pem"),
             "XCP_TLS_KEY": str(tmp_path / "server.key"),
             "XCP_CLIENT_CA_BUNDLE": str(tmp_path / "ca.pem"), **env})
    ctx = ssl.create_default_context(cafile=str(tmp_path / "ca.pem"))
    try:
        for _ in range(200):
            with contextlib.suppress(OSError):
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            time.sleep(0.05)
        time.sleep(0.5)
        yield f"https://localhost:{port}", ctx
    finally:
        p.kill()
        p.wait()
    log.seek(0)
    assert "Traceback" not in (said := log.read()), said[-2000:]


def test_nor_over_tls(tmp_path):
    with over_tls(tmp_path) as (base, ctx):
        check_connection_limits(base, ctx)


def test_a_stalled_handshake_counts_and_is_cut_off(tmp_path):
    with over_tls(tmp_path, XCP_HEADER_TIMEOUT="2") as (base, ctx):
        port = int(base.rsplit(":", 1)[1])
        for first in (b"", b"\x16\x03\x01\x02\x00\x01"):       # silence; half a hello
            stalled = []
            for _ in range(4):
                c = socket.create_connection(("127.0.0.1", port), 5)
                c.sendall(first) if first else None
                stalled.append(c)
            time.sleep(0.3)
            with pytest.raises(OSError):                # this address has its four
                ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), 5),
                                server_hostname="localhost")
            time.sleep(2.2)
            for c in stalled:
                c.settimeout(1)
                with contextlib.suppress(ConnectionResetError):
                    while c.recv(100):
                        pass
                c.close()
            assert httpx.get(base + "/health", verify=ctx).status_code == 200


def test_tls_survives_every_kind_of_hello(tmp_path):
    with over_tls(tmp_path, XCP_MAX_CONNECTIONS_PER_ADDRESS="50",
                  XCP_MAX_CONNECTIONS="50") as (base, ctx):
        port = int(base.rsplit(":", 1)[1])
        for i in range(60):                             # more than there are places
            c = socket.create_connection(("127.0.0.1", port), 5)
            if i % 3:
                c.sendall(b"GET / HTTP/1.1\r\n\r\n" if i % 3 == 1 else os.urandom(300))
            c.close()
        time.sleep(0.5)                                 # long enough to notice they left
        # The request in the same breath as the end of the handshake, many at once.
        def ask(i):
            with ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), 5),
                                 server_hostname="localhost") as s:
                s.sendall(b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                got = b""
                while part := s.recv(65536):
                    got += part
                return got.startswith(b"HTTP/1.1 200") and got.rstrip().endswith(b"}")
        with ThreadPoolExecutor(20) as pool:
            assert all(pool.map(ask, range(200)))
        big = httpx.post(base + "/v1/a2t/call", verify=ctx, content=b"{" + b" " * 3_000_000)
        assert big.status_code in (400, 401, 413, 429)
        with httpx.Client(verify=ctx) as c:
            assert {c.get(base + "/health").status_code for _ in range(20)} == {200}


def test_a_request_in_the_same_packet_as_the_handshakes_end(tmp_path):
    import ssl
    with over_tls(tmp_path) as (base, ctx):
        for _ in range(20):
            with socket.create_connection(("127.0.0.1", int(base.rsplit(":", 1)[1])), 5) as c:
                into, out = ssl.MemoryBIO(), ssl.MemoryBIO()
                tls = ctx.wrap_bio(into, out, server_hostname="localhost")
                while True:
                    try:
                        tls.do_handshake()
                        break
                    except ssl.SSLWantReadError:
                        c.sendall(out.read())
                        into.write(c.recv(65536))
                tls.write(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
                c.sendall(out.read())                   # both at once
                got = b""
                while b"200 OK" not in got:
                    into.write(c.recv(65536))           # times out if the request was lost
                    with contextlib.suppress(ssl.SSLWantReadError):
                        got += tls.read(65536)


# ── Node gateways and wrappers count together too ──────────────────────────
def test_node_runs_the_same_scripts():
    import re
    from trust import shared as SH
    js = (ROOT / "core/gateway-ts/state.mjs").read_text()
    now = re.search(r"const NOW = `(.*?)`;", js, re.S)[1]
    for name, py in (("RATE", SH._RATE), ("HOLD", SH._HOLD)):
        assert now + re.search(rf"const {name} = NOW \+ `(.*?)`;", js, re.S)[1] == py
    assert f"LEASE = {SH.LEASE};" in js


def needs_node():
    from test_hardening import NODE
    if not NODE:
        pytest.skip("node, or `npm ci` in core/gateway-ts, is missing")


def test_node_gateways_share_one_allowance_with_each_other_and_python(url):
    needs_node()
    from test_hardening import node_call, node_gateway, slow_tool
    ts, second = "core/gateway-ts/gateway.mjs", "impl/node/server.mjs"
    fp = {"footprint": "0x" + "ab" * 32}
    with slow_tool(0.4) as (up, seen):
        env = {"XCP_SHARED_STATE": url, "XCP_UPSTREAMS": json.dumps({"s": up}),
               "XCP_ADMIN_TOKEN": "t"}
        with node_gateway(ts, **env) as (one, _), node_gateway(ts, **env) as (two, _), \
                node_gateway(second, **env) as (three, _):
            assert httpx.post(one + "/v1/session/open", json={
                **fp, "agentId": 1, "tier": "A0xH1"}).status_code == 200
            call = lambda b: httpx.post(b + "/v1/a2t/call", **node_call())  # noqa: E731
            with ThreadPoolExecutor(10) as pool:
                codes = sorted(r.status_code for r in pool.map(call, [one, two] * 5))
            assert seen["peak"] == 4 and codes == [200] * 4 + [429] * 6, codes
            assert call(three).status_code == 502, "the third knows the session"
            # A0xH1 holds 150 units and a call costs 5. The Python limiter sees what is left.
            lim = SharedLimiter(Store(url))
            ask = lambda: lim.check(agent_key="1", tier="A0xH1", method="tools/call")  # noqa: E731
            left = 0
            while ask().allowed:
                left += 1
            assert 14 <= left <= 21, left
            assert call(two).status_code == 429
            import redis
            db = redis.from_url(url)
            db.delete("-", *db.keys("{xcp}:rate:*"))
            r = httpx.post(three + "/admin/revoke", json=fp,
                           headers={"authorization": "Bearer t"})
            assert r.json()["permanent"] is True
            for b in (one, two, three):
                db.delete("-", *db.keys("{xcp}:rate:*"))     # strangers share one of these too
                assert call(b).status_code == 401
                assert httpx.post(b + "/v1/session/open", json={
                    **fp, "agentId": 1}).status_code == 403
            assert SharedBrakes(Store(url)).is_revoked(fp["footprint"]), "Python's list too"


@pytest.mark.parametrize("script", ["core/gateway-ts/gateway.mjs", "impl/node/server.mjs"])
def test_a_node_gateway_stops_without_redis_and_comes_back(script, server, url):
    needs_node()
    from test_hardening import node_call, node_gateway
    opened = {"footprint": "0x" + "ab" * 32, "agentId": 1, "tier": "A1xH1"}
    with node_gateway(script, XCP_SHARED_STATE=url) as (base, proc):
        assert httpx.post(base + "/v1/session/open", json=opened).status_code == 200
        ok = httpx.post(base + "/v1/a2t/call", **node_call()).status_code
        server.stop()
        try:
            for _ in range(3):
                r = httpx.post(base + "/v1/a2t/call", **node_call())
                assert r.status_code == 503 and "not made" in r.text
            assert httpx.get(base + "/health").status_code == 200
        finally:
            server.start()
        time.sleep(1.1)
        assert httpx.post(base + "/v1/a2t/call", **node_call()).status_code == ok
        assert proc.poll() is None


def test_a_redis_that_freezes_does_not_freeze_a_node_gateway(server, url):
    needs_node()
    import signal
    from test_hardening import node_call, node_gateway
    with node_gateway("core/gateway-ts/gateway.mjs", XCP_SHARED_STATE=url) as (base, _):
        assert httpx.post(base + "/v1/a2t/call", **node_call()).status_code == 401
        server.proc.send_signal(signal.SIGSTOP)
        try:
            with ThreadPoolExecutor(3) as pool:
                rs = list(pool.map(lambda _: httpx.post(
                    base + "/v1/a2t/call", timeout=4, **node_call()), range(3)))
            assert [r.status_code for r in rs] == [503] * 3
        finally:
            server.proc.send_signal(signal.SIGCONT)


def test_a_node_gateway_reaches_redis_over_tls_with_a_password(tmp_path):
    needs_node()
    import test_oauth as T
    from test_hardening import node_gateway
    if not REDIS:
        pytest.skip("redis-server is not installed")
    ca, port = T.cert("ca", ca=True), free()
    T.write(tmp_path, "ca", ca), T.write(tmp_path, "server", T.cert("localhost", ca))
    T.write(tmp_path, "other", T.cert("other", ca=True))
    r = Redis(tmp_path, "--tls-port", str(port), "--tls-cert-file", str(tmp_path / "server.pem"),
              "--tls-key-file", str(tmp_path / "server.key"), "--tls-ca-cert-file",
              str(tmp_path / "ca.pem"), "--tls-auth-clients", "no")
    import redis
    redis.Redis(port=r.port).config_set("requirepass", "p@ss/word")
    at = lambda pw, ca: f"rediss://:{pw}@localhost:{port}/2?ssl_ca_certs={tmp_path / ca}"  # noqa: E731
    script = "core/gateway-ts/gateway.mjs"
    try:
        with node_gateway(script, XCP_SHARED_STATE=at("p%40ss%2Fword", "ca.pem")) as (base, _):
            assert httpx.post(base + "/v1/session/open", json={
                "footprint": "0x" + "ab" * 32, "agentId": 1}).status_code == 200
        for bad in (at("wrong", "ca.pem"), at("p%40ss%2Fword", "other.pem"),
                    at("p%40ss%2Fword", "ca.pem") + "&ssl_cert_reqs=none"):
            with node_gateway(script, XCP_SHARED_STATE=bad) as (_, proc):
                assert proc.wait(5), "it started anyway"
    finally:
        r.stop()


def test_node_obeys_what_the_judges_and_people_decided(url, pair):
    needs_node()
    import subprocess as sp
    from test_hardening import NODE
    one = pair()
    rec = P.sign(TP.record(), TP.KEY)
    script = f"""
      import {{ readFileSync, writeFileSync }} from "node:fs";
      import {{ sharedFrom }} from "{ROOT}/core/gateway-ts/state.mjs";
      import {{ standingFrom }} from "{ROOT}/core/gateway-ts/trust.mjs";
      const s = standingFrom([{json.dumps(rec)}], {json.dumps(TP.REACH)}, ["{TP.HUMAN.lower()}"]);
      s.shared = await sharedFrom();
      const go = (purpose, target) => s.admit({{footprint: "{TP.FP}", purpose, scope: "{TP.GOOD}",
        targets: [target], signed: true, onWire: true}});
      console.log(JSON.stringify([await go("{TP.PID}", "{TP.MID}"), await go("", "{TP.LOW}")]));"""

    def node():
        r = sp.run([NODE, "--input-type=module", "-e", script], capture_output=True, text=True,
                   env={**os.environ, "XCP_SHARED_STATE": url}, timeout=10)
        assert not r.returncode, r.stderr
        return json.loads(r.stdout)
    assert [x["tier"] for x in node()] == ["hearth", "hell"] and not node()[1]["refusal"]
    # Two calls there; the third here is the last before a person must look again.
    assert one.admit(TP.FP, TP.PID, TP.GOOD, [TP.MID]).tier is S.Tier.HEARTH
    assert "due for human review" in node()[0]["refusal"]
    one.conflict(TP.FP, "", TP.GOOD, "refused here")
    assert "refused here" in node()[1]["refusal"]
    one.suspend(TP.PID, "on hold")
    assert all("on hold" in x["refusal"] for x in node())


def test_copies_of_a_wrapper_share_their_slots(url, server, monkeypatch):
    import asyncio
    from test_hardening import wrapped_call, wrapper

    async def send(request):
        await asyncio.sleep(0.3)
        return httpx.Response(200, json={})
    env = {"XCP_SHARED_STATE": url, "XCP_WRAPPER_MAX_PER_AGENT": "2",
           "XCP_WRAPPER_MAX_IN_FLIGHT": "3"}

    async def run():
        apps = [wrapper(monkeypatch, send=send, **env)["app"] for _ in range(2)]
        clients = [httpx.AsyncClient(transport=httpx.ASGITransport(app=a), base_url="http://x",
                                     timeout=10) for a in apps]
        go = lambda i, who: clients[i % 2].post("/mcp", **wrapped_call(who, id="a"))  # noqa: E731
        first = await asyncio.gather(*[go(i, "1") for i in range(4)],
                                     *[go(i, "2") for i in range(4)])
        after = await go(0, "1")
        server.stop()
        try:
            gone = await go(0, "1")
        finally:
            server.start()
        return [r.status_code for r in first], after.status_code, gone
    codes, after, gone = asyncio.run(run())
    each = {codes[:4].count(200), codes[4:].count(200)}
    assert each == {1, 2} and codes.count(429) == 5, codes      # two at most, three in all
    assert after == 200 and gone.status_code == 503 and "not made" in gone.text


def test_a_tool_server_takes_many_from_one_gateway():
    with service("server", XCP_MAX_CONNECTIONS="300", XCP_HEADER_TIMEOUT="60") as base:
        port = int(base.rsplit(":", 1)[1])
        conns = [socket.create_connection(("127.0.0.1", port)) for _ in range(280)]
        assert httpx.get(base + "/health").status_code == 200
        let_go(conns)


def test_both_languages_agree_on_what_an_address_is():
    from protocol.http_timeouts import address_of
    from test_node_trust import NODE, node
    ips = ["1.2.3.4", "::ffff:1.2.3.4", "2001:db8:1:2:3:4:5:6", "2001:db8:1:2::9", "2001:DB8:1:3::",
           "::1", "fe80::1%eth0", "2001:db8::1:0:0:1", "", "/tmp/sock"]
    mine = [address_of((ip, 1)) for ip in ips]
    assert mine[0] == mine[1] == "1.2.3.4" and mine[2] == mine[3] != mine[4]
    assert mine[-2:] == ["", ""] and address_of(None) == ""
    if NODE:
        same = lambda xs: [xs.index(x) for x in xs]  # noqa: E731
        assert same(node([["addressOf", ip] for ip in ips])) == same(mine)


@pytest.mark.parametrize("name", ["XCP_MAX_CONNECTIONS", "XCP_MAX_CONNECTIONS_PER_ADDRESS"])
def test_a_mistyped_connection_limit_stops_the_start(name):
    with pytest.raises(RuntimeError):
        with service(**{name: "-1"}):
            pass


@pytest.mark.parametrize("value", ["0", "-1", "nan", "x"])
def test_a_timeout_cannot_be_turned_off_by_accident(value):
    from protocol.http_limits import seconds
    with pytest.raises(ValueError):
        seconds(value)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
