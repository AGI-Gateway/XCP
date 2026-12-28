"""
Do the Node gateways believe the same signatures the Python gateway does?

They use a different library, and the message layouts in core/gateway-ts/trust.mjs were
written here, so both are held to eth_account's answers over many inputs, good and
spoiled. Then both gateways run, over TLS, with certificates.
"""
from __future__ import annotations

import base64
import copy
import http.server
import json
import os
import random
import shutil
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from eth_account import Account                     # noqa: E402
from eth_account.messages import encode_defunct     # noqa: E402

import test_oauth as T                              # noqa: E402
import test_purpose as TP                           # noqa: E402
from protocol import mandate as M                   # noqa: E402
from protocol.hashing import digest                 # noqa: E402
from protocol.signing import who_has                # noqa: E402
from test_hardening import GATEWAYS, slow_tool      # noqa: E402
from trust import purpose as P                      # noqa: E402

# Their one dependency is installed with `npm ci` in core/gateway-ts.
NODE = (ROOT / "core/gateway-ts/node_modules/@noble/curves").is_dir() and shutil.which("node")
if not NODE and os.getenv("CI"):
    raise SystemExit("node, or `npm ci` in core/gateway-ts, is missing, so the Node gateways went untested")
pytestmark = pytest.mark.skipif(not NODE, reason="node, or `npm ci` in core/gateway-ts, is missing")

SPONSOR, STRANGER, HUMAN = ("0x" + d * 64 for d in "567")
N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
FP, NOW = "0x" + "ab" * 32, 1_800_000_000
rnd = random.Random(7)


def addr(key):
    return Account.from_key(key).address


def node(jobs):
    """Run each [function, ...arguments] in trust.mjs."""
    script = """
      import * as T from %s;
      const jobs = JSON.parse(await new Response(process.stdin).text());
      console.log(JSON.stringify(jobs.map(([f, ...a]) => {
        if (f === "digest") return T.digest(Buffer.from(a[0], "base64"));
        if (f === "refusal") return T.mandateRefusal(a[0], {...a[1], signers: new Set(a[1].signers)});
        return T[f](...a);
      })));""" % json.dumps((ROOT / "core/gateway-ts/trust.mjs").as_uri())
    r = subprocess.run([NODE, "--input-type=module", "-e", script], input=json.dumps(jobs),
                       capture_output=True, text=True)
    assert not r.returncode, r.stderr
    return json.loads(r.stdout)


def test_the_cryptography_is_the_audited_release_and_nothing_else():
    d = ROOT / "core/gateway-ts"
    assert json.loads((d / "package.json").read_text())["dependencies"] == {
        "@noble/curves": "2.3.0"}
    lock = json.loads((d / "package-lock.json").read_text())["packages"]
    assert {k: v["version"] for k, v in lock.items() if k} == {
        "node_modules/@noble/curves": "2.3.0", "node_modules/@noble/hashes": "2.3.0"}
    for v in list(lock.values())[1:]:
        assert v["resolved"].startswith("https://registry.npmjs.org/") and v["integrity"]


def test_the_hash_is_keccak256_at_every_length():
    data = [rnd.randbytes(n) for n in [*range(0, 300), 1000, 4096]]
    assert node([["digest", base64.b64encode(d).decode()] for d in data]) == [
        digest(d) for d in data]


def python_signer(text, sig):
    try:
        return Account.recover_message(encode_defunct(text=text), signature=sig).lower()
    except Exception:                                   # noqa: BLE001
        return None


def test_signers_are_recovered_as_eth_account_does():
    cases = []
    for i in range(150):
        key, text = "0x" + rnd.randbytes(32).hex(), "é" * (i % 5) + str(i)
        sig = Account.sign_message(encode_defunct(text=text), private_key=key).signature
        r, s, v = sig[:32], int.from_bytes(sig[32:64], "big"), sig[64]
        flip = bytearray(sig)
        flip[rnd.randrange(64)] ^= 1 << rnd.randrange(8)
        cases += [(text, x) for x in (
            sig, bytes(flip), sig[:64] + bytes([v ^ 7]),     # 27 <-> 28
            sig[:64] + bytes([v - 27]), sig[:64] + bytes([rnd.randrange(2, 27)]),
            r + (N - s).to_bytes(32, "big") + bytes([v]), sig[:64], sig + b"\0")]
    text, sig = "x", Account.sign_message(encode_defunct(text="x"), private_key=SPONSOR).signature
    zero, top, n = bytes(32), b"\xff" * 32, N.to_bytes(32, "big")
    cases += [(text, a + b + b"\x1b") for a in (zero, top, n, sig[:32])
              for b in (zero, top, n, sig[32:64])]
    want = [python_signer(t, s) for t, s in cases]
    got = node([["recoverText", t, "0x" + s.hex()] for t, s in cases])
    wrong = [(c[1].hex(), w, g) for c, w, g in zip(cases, want, got) if w != g]
    assert not wrong, wrong[:3]
    assert sum(w is not None for w in want) > 300


def mandates():
    def m(**over):
        kw = {"agent": FP, "scope": ["mcp:tools/read"], "not_after": NOW + 600,
              "mandate_id": "m-1", **over}
        return M.sign(kw.pop("key", SPONSOR), **kw)
    good = m()
    yield good
    for scope in (["mcp:tools/*"], ["a", "mcp:tools/read"], ["*"], ["é✓😀\x7f\"\\\n\t\x01/", "*"],
                  ["mcp:tools/readx"], ["mcp:tools/rea"], ["x"] * 256 + []):
        yield m(scope=scope)
    yield m(mandate_id="é😀\u2028")
    yield m(key=STRANGER)
    yield m(agent="0x" + "cd" * 32)
    yield m(chain_id=1)
    for t in (NOW - 1, NOW, NOW + 1, NOW + 90 * 86400, NOW + 90 * 86400 + 1):
        yield m(not_after=t)
    yield {**good, "delegator": good["delegator"].lower()}
    yield {**good, "delegator": addr(STRANGER)}
    yield {**m(key=STRANGER), "delegator": good["delegator"]}
    yield {**good, "signature": good["signature"][2:]}
    yield {**good, "agent": FP.upper().replace("0X", "0x")}
    for k in good:
        yield {a: b for a, b in good.items() if a != k}
        for bad in (None, "", 0, -1, 1.5, True, [], [""], [1], {}, "x", ["mcp:tools/read", ""],
                    ["mcp:tools/read"] * 257):
            yield {**good, k: bad}
    yield from (None, [], "x", 5, {})


def test_both_gateways_refuse_the_same_mandates():
    jobs = list(mandates())
    for scope in ("mcp:tools/read", ""):
        want = [M.refusal(m, footprint=FP, scope=scope, signers={addr(SPONSOR).lower()}, now=NOW)
                for m in jobs]
        got = node([["refusal", m, {"footprint": FP, "scope": scope, "chainId": 8453, "now": NOW,
                                    "signers": [addr(SPONSOR).lower()]}] for m in jobs])
        wrong = [(m, w, g) for m, w, g in zip(jobs, want, got) if w != g]
        assert not wrong, wrong[:3]
        assert not scope or 5 < want.count("") < len(want)


HYBRID = SPONSOR + "+mldsa65:0x" + "8" * 64
HYBRID_2 = STRANGER + "+mldsa65:0x" + "9" * 64
MLDSA = bool(NODE) and subprocess.run([NODE, "-e", "crypto.generateKeyPairSync('ml-dsa-65')"],
                                      capture_output=True).returncode == 0
if os.getenv("XCP_REQUIRE_MLDSA") and not MLDSA:
    raise SystemExit("this Node has no ML-DSA, so hybrid signatures went untested")
mldsa = pytest.mark.skipif(not MLDSA, reason="needs Node 24.7")


@mldsa
def test_both_gateways_read_the_same_hybrid_signatures():
    from test_pq import spoiled
    me, sign = who_has(HYBRID), lambda k: M.sign(
        k, agent=FP, scope=["*"], not_after=NOW + 60, mandate_id="é")
    good, other = sign(HYBRID), sign(HYBRID_2)
    jobs = [good, other, sign(SPONSOR)]
    for bad in spoiled(good["signature"], other["signature"]).values():
        jobs += [{**good, "signature": bad}, {**good, "signature": bad, "delegator": addr(SPONSOR)}]
    for signers in ([me], [addr(SPONSOR).lower()]):
        want = [M.refusal(m, footprint=FP, scope="x", signers=signers, now=NOW) for m in jobs]
        got = node([["refusal", m, {"footprint": FP, "scope": "x", "chainId": 8453, "now": NOW,
                                    "signers": signers}] for m in jobs])
        # Which half was wrong is not said, so only the decision is compared.
        assert [bool(w) for w in want] == [bool(g) for g in got], list(zip(want, got))
        assert want.count("") == 1


def test_a_merkle_root_is_not_accepted_as_a_signer():
    m = M.sign(STRANGER, agent=FP, scope=["*"], not_after=NOW + 9, mandate_id="m")
    assert not M.refusal(m, footprint=FP, scope="x", root=m["leaf"], now=NOW)
    assert "does not trust" in node([["refusal", m, {
        "footprint": FP, "scope": "x", "chainId": 8453, "now": NOW, "signers": [],
        "root": m["leaf"]}]])[0]


# ── running, over TLS ──────────────────────────────────────────────────────
@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")
    ca, rogue = T.cert("ca", ca=True), T.cert("rogue", ca=True)
    for name, pair in {"ca": ca, "server": T.cert("localhost", ca), "a": T.cert("a", ca),
                       "b": T.cert("b", ca), "z": T.cert("z", rogue)}.items():
        T.write(d, name, pair)
    return d


def fingerprint(pki, name):
    return digest(ssl.PEM_cert_to_DER_cert((pki / f"{name}.pem").read_text()))


def purposes(pki, tmp_path, key=HUMAN, **over):
    rec = TP.record(agents=[fingerprint(pki, "a")], reviewAfterCalls=50, **over)
    rec["background"]["laws"][0]["why"] = "é \"quoted\"\n"
    f = tmp_path / "purposes.json"
    f.write_text(json.dumps([P.sign(rec, key)]))
    return str(f)


class Gate:
    def __init__(self, pki, script, tmp_path, **env):
        self.pki, self.port = pki, T.free()
        reach = tmp_path / "reach.json"
        reach.write_text(json.dumps(TP.REACH))
        self.env = {**{k: v for k, v in os.environ.items() if not k.startswith("XCP_")},
                    GATEWAYS[script]: str(self.port), "XCP_RATE_LIMIT": "1",
                    "XCP_MANDATE_SIGNERS": addr(SPONSOR), "XCP_TLS_CERT": str(pki / "server.pem"),
                    "XCP_TLS_KEY": str(pki / "server.key"),
                    "XCP_CLIENT_CA_BUNDLE": str(pki / "ca.pem"), "XCP_REACH": str(reach),
                    "XCP_PURPOSE_SIGNERS": addr(HUMAN), **env}
        self.script = script

    def __enter__(self):
        self.p = subprocess.Popen([NODE, str(ROOT / self.script)], env=self.env,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for _ in range(100):
            try:
                self.http(None).get("/health")
                return self
            except httpx.TransportError:
                assert self.p.poll() is None, self.p.stdout.read()
                time.sleep(0.05)
        raise RuntimeError("did not start")

    def __exit__(self, *a):
        self.p.kill()
        self.p.wait()

    def http(self, who):
        ctx = ssl.create_default_context(cafile=str(self.pki / "ca.pem"))
        if who:
            ctx.load_cert_chain(self.pki / f"{who}.pem", self.pki / f"{who}.key")
        return httpx.Client(base_url=f"https://localhost:{self.port}", verify=ctx)

    def open(self, who="a", fp=None, **body):
        return self.http(who).post("/v1/session/open", json={
            "footprint": fp or fingerprint(self.pki, who), "agentId": 7, **body})

    def call(self, who="a", fp=None, tool="invoice.read", purpose=TP.PID, key=SPONSOR,
             path="/v1/a2t/call", body=None, scopes=("*",)):
        fp = fp or fingerprint(self.pki, who)
        m = M.sign(key, agent=fp, scope=list(scopes), not_after=int(time.time()) + 60,
                   mandate_id="m")
        r = self.http(who).post(path, headers={
            "xcp-agent-identity": f"7;8453;{fp}", "xcp-mandate": json.dumps(m),
            "xcp-purpose": purpose}, json=body or {"server": "s", "tool": tool})
        d = r.json() if r.content else {}
        return r.status_code, d.get("reason") or str(d.get("error", ""))


def refused(got, text, code=403):
    assert got[0] == code and text in got[1], got


OPENSSL_35 = bool(NODE) and subprocess.run(
    [NODE, "-e", "require('tls').createSecureContext({ecdhCurve:'X25519MLKEM768'})"],
    capture_output=True).returncode == 0


@pytest.mark.skipif(not (MLDSA and OPENSSL_35 and ssl.OPENSSL_VERSION_INFO >= (3, 5)),
                    reason="needs Node 24.7, and OpenSSL 3.5 in Python")
@pytest.mark.parametrize("script", GATEWAYS)
def test_a_node_gateway_required_to_be_post_quantum(script, pki, tmp_path):
    me = who_has(HYBRID)
    seen = []

    class Old(http.server.BaseHTTPRequestHandler):      # a tool server from before
        def do_POST(self):
            seen.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain(pki / "server.pem", pki / "server.key")
    c.set_ecdh_curve("prime256v1")
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Old)
    s.socket = c.wrap_socket(s.socket, server_side=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    env = {"XCP_RATE_LIMIT": "0", "XCP_MANDATE_SIGNERS": me, "XCP_PURPOSE_SIGNERS": "",
           "XCP_UPSTREAMS": json.dumps({"s": f"https://localhost:{s.server_port}/mcp"}),
           "NODE_EXTRA_CA_CERTS": str(pki / "ca.pem")}
    try:
        for pq, ran in (("prefer", 1), ("require", 0)):
            seen.clear()
            with Gate(pki, script, tmp_path, XCP_PQ=pq, **env) as g:
                assert g.open().status_code == 200
                refused(g.call(key=SPONSOR), "does not trust")
                got = g.call(key=HYBRID)
                assert got[0] != 403 and (script != "core/gateway-ts/gateway.mjs"
                                          or len(seen) == ran), (pq, got, seen)
                old = ssl.create_default_context(cafile=str(pki / "ca.pem"))
                old.set_ecdh_curve("X25519")
                old = httpx.Client(base_url=f"https://localhost:{g.port}", verify=old)
                if ran:
                    assert old.get("/health").status_code == 200
                else:
                    with pytest.raises(httpx.ConnectError):
                        old.get("/health")
    finally:
        s.shutdown()
    env["XCP_MANDATE_SIGNERS"] = addr(SPONSOR)
    with pytest.raises(AssertionError, match="no post-quantum key"):
        Gate(pki, script, tmp_path, XCP_PQ="require", **env).__enter__()


@pytest.mark.parametrize("script", GATEWAYS)
def test_a_node_gateway_checks_who_signed_and_who_is_asking(script, pki, tmp_path):
    ran = 502                                           # it got as far as the tool
    with Gate(pki, script, tmp_path, XCP_RATE_LIMIT="0") as g:
        for who in "ab":
            assert g.open(who, tier="A2xH2").json()["tier"] == "A1xH0", "not what it claimed"
        assert g.open("b", fp=fingerprint(pki, "a")).status_code == 403
        assert g.open("z").status_code == 403, "a CA nobody trusts"
        body = {"server": "none", "tool": "read"}
        done = g.call(body=body)
        assert done[0] in (404, ran), done
        refused(g.call(body=body, key=STRANGER), "does not trust")
        a = fingerprint(pki, "a")
        refused(g.call("b", fp=a, body=body), "not the certificate", 401)
        refused(g.call(None, fp=a, body=body), "no trusted client certificate", 401)
        # A real mandate, for somebody else.
        m = M.sign(SPONSOR, agent=a, scope=["*"], not_after=int(time.time()) + 60, mandate_id="m")
        r = g.http("b").post("/v1/a2t/call", json=body, headers={
            "xcp-agent-identity": f"7;8453;{fingerprint(pki, 'b')}", "xcp-mandate": json.dumps(m)})
        assert r.status_code == 403 and "another agent" in r.text


@pytest.mark.parametrize("script", GATEWAYS)
def test_a_node_gateway_keeps_hearth_and_closes_heaven(script, pki, tmp_path):
    with slow_tool(0) as (url, _), Gate(
            pki, script, tmp_path, XCP_PURPOSES=purposes(pki, tmp_path),
            XCP_UPSTREAMS=json.dumps({"s": url})) as g:
        ok = 200 if "gateway-ts" in script else 502
        for who in "ab":
            g.open(who, tier="A1xH0")
        at = lambda tool: {"server": "s", "tool": tool}  # noqa: E731
        assert g.call()[0] == ok
        assert g.call("b")[0] == ok, "Hell may still use what stands in Hell"
        refused(g.call(tool="vault"), "vault stands in heaven")
        # "unlisted" is Hearth; this purpose does not cover it.
        refused(g.call(body=at("unlisted")), "does not serve this purpose")
        refused(g.call("b", body=at("unlisted")), "not one this agent was given")
        refused(g.call(tool="marketing.send"), "GDPR")
        if ok == 200:
            assert g.call(path="/v1/a2a/delegate", body={"peerDid": "bob", "server": "s"})[0] == ok
            assert g.call(path="/v1/t2t/pipe", body={"src": "a", "dst": "b", "server": "s"})[0] == ok
            refused(g.call("b", path="/v1/a2a/delegate", body={"peerDid": "bob", "server": "s"}),
                    "above the reach of hell")
        # One conflict in Hell ends that agent's Hell traffic, and nobody else's.
        assert g.call("b", scopes=["none"])[0] == 403
        refused(g.call("b"), "killed after a conflict")
        assert g.call()[0] == ok


@pytest.mark.parametrize("script", GATEWAYS)
@pytest.mark.parametrize("env,why", [
    ({"XCP_MANDATE_SIGNERS": "0x12"}, "not an address"),
    ({"XCP_MANDATE_SIGNERS": "", "PURPOSES": "good"}, "XCP_PURPOSES needs"),
    ({"XCP_TLS_CERT": "", "PURPOSES": "good"}, "XCP_PURPOSES needs"),
    ({"XCP_TLS_KEY": ""}, "XCP_TLS_CERT needs"),
    ({"PURPOSES": "stranger"}, "not signed by a trusted signer"),
    ({"PURPOSES": "edited"}, "not signed by a trusted signer"),
    ({"PURPOSES": "extra"}, "malformed"),
])
def test_a_node_gateway_will_not_start_half_protected(script, env, why, pki, tmp_path):
    env = dict(env)
    if kind := env.pop("PURPOSES", ""):
        f = Path(purposes(pki, tmp_path, STRANGER if kind == "stranger" else HUMAN))
        recs = copy.deepcopy(json.loads(f.read_text()))
        if kind == "edited":
            recs[0]["scopes"].append("mcp:tools/payroll.*")
        if kind == "extra":
            recs[0]["note"] = "x"
        f.write_text(json.dumps(recs))
        env["XCP_PURPOSES"] = str(f)
    g = Gate(pki, script, tmp_path, **env)
    r = subprocess.run([NODE, str(ROOT / script)], env=g.env, capture_output=True, text=True,
                       timeout=10)
    assert r.returncode and why in r.stderr, r.stderr[-300:]


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
