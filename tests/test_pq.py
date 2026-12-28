"""
Would XCP's signatures and secrets outlive the elliptic curve?

A hybrid needs both of its halves, everywhere a signature is read, and nobody can have the
weaker one accepted by cutting the stronger one off. Connections are made for real.
"""
from __future__ import annotations

import base64
import json
import os
import re
import ssl
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
from eth_account.messages import encode_defunct     # noqa: E402

from protocol import mandate as M, pq, signing as S  # noqa: E402

A = "0x" + "11" * 32
KEY = A + S.MARK + "0x" + "22" * 32
OTHER = "0x" + "33" * 32 + S.MARK + "0x" + "44" * 32
FP, HI = "0x" + "ab" * 32, encode_defunct(text="hi")


def parts(sig):
    b = base64.urlsafe_b64decode(sig[8:] + "=" * (-len(sig[8:]) % 4))
    return b[:65], b[65:2017], b[2017:]


def joined(*p):
    return S.PREFIX + base64.urlsafe_b64encode(b"".join(p)).decode().rstrip("=")


def spoiled(sig, other):
    """Ways to have one half of a hybrid signature accepted without the other."""
    c, pub, post = parts(sig)
    c2, pub2, post2 = parts(other)
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]   # noqa: E731
    text = sig[8:]
    return {"classical half alone": "0x" + c.hex(), "another's ML-DSA key": joined(c, pub2, post2),
            "another's secp256k1 key": joined(c2, pub, post), "a changed curve part": joined(
                flip(c, 40), pub, post), "a changed key": joined(c, flip(pub, 100), post),
            "a changed ML-DSA part": joined(c, pub, flip(post, 500)),
            "no ML-DSA part": joined(c, pub), "one byte more": joined(c, pub, post, b"\0"),
            "zeros": joined(c, pub, bytes(3309)), "padded": sig + "==",
            "a line break": S.PREFIX + text[:50] + "\n" + text[50:],
            "other spelling of the last character": sig[:-1] + chr(ord(sig[-1]) + 1),
            "nothing": S.PREFIX, "upper case": sig.upper()}


def test_both_halves_or_nobody():
    sig, me = S.sign(HI, KEY), S.who_has(KEY)
    assert S.signer(HI, sig) == me and S.is_hybrid(me) and len(sig) == S.MAX_TEXT
    assert S.address_of(me) == S.who_has(A).lower(), "an upgrade keeps the address"
    for what, bad in spoiled(sig, S.sign(HI, OTHER)).items():
        try:
            who = S.signer(HI, bad)
        except Exception:                               # noqa: BLE001
            continue
        assert who != me, what
    with pytest.raises(S.SigningError):
        S.signer(encode_defunct(text="ho"), sig)
    # The same key used outside XCP signs nothing here.
    c, pub, _ = parts(sig)
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    bare = MLDSA65PrivateKey.from_seed_bytes(b"\x22" * 32).sign(S._bytes(HI))
    with pytest.raises(S.SigningError):
        S.signer(HI, joined(c, pub, bare))


def test_lists_name_a_person_once_and_typos_are_caught(monkeypatch):
    me = S.who_has(KEY)
    assert S.names([me.upper().replace("0X", "0x"), " "], "L") == {me}
    with pytest.raises(S.SigningError, match="twice"):
        S.names([me, S.address_of(me)], "L")
    for bad in (me[:-1], me + "0", me.replace("mldsa65", "mldsa44"), "0x12"):
        with pytest.raises(S.SigningError, match="not an address"):
            S.names([bad], "L")
    monkeypatch.setenv("XCP_PQ", "require")
    with pytest.raises(S.SigningError, match="no post-quantum key"):
        S.names([S.address_of(me)], "L")
    monkeypatch.setenv("XCP_PQ", "yes please")
    with pytest.raises(S.SigningError, match="prefer or require"):
        S.required()


def test_a_mandate_cannot_be_downgraded():
    now, me = int(time.time()), S.who_has(KEY)
    m = M.sign(KEY, agent=FP, scope=["*"], not_after=now + 60, mandate_id="m")
    judge = lambda x, who: M.refusal(x, footprint=FP, scope="a", signers=who, now=now)  # noqa: E731
    assert m["delegator"] == me and judge(m, {me}) == ""
    for what, bad in spoiled(m["signature"], M.sign(
            OTHER, agent=FP, scope=["*"], not_after=now + 60, mandate_id="m")["signature"]).items():
        assert judge({**m, "signature": bad}, {me}), what
        assert judge({**m, "signature": bad, "delegator": S.address_of(me)}, {me}), what
    # Whoever breaks the curve holds the address's key and still cannot sign.
    stolen = M.sign(A, agent=FP, scope=["*"], not_after=now + 60, mandate_id="m")
    assert "does not trust" in judge(stolen, {me}) and judge(stolen, {S.address_of(me)}) == ""


def documents(k, k2):
    """Every kind of document XCP signs: name -> why it is refused, with these keys."""
    import test_purpose as TP
    from federation import cluster as C, delegation as D, identity as I, transport as X
    from receipts import receipt as R
    from security.xcpsec import supplychain as SC
    from telemetry import journal as J
    from trust import brakes as B, purpose as P, standing as T, toolpins as Z
    from trustfirewall import delegation as TD, stateless as SL
    now, me = int(time.time()), S.who_has(k).lower()

    def attempt(f):
        try:
            out = f()
            return "" if out in (None, True, []) else str(out)
        except Exception as e:                          # noqa: BLE001
            return f"{type(e).__name__}: {e}"

    def purpose():
        P.Register.load([P.sign(TP.record(), k)], [me])

    def judgment():
        judges = [k, k2, "0x" + "77" * 32 + S.MARK + "0x" + "78" * 32 if S.MARK in k
                  else "0x" + "77" * 32]
        reg = TP.P.Register()
        s = T.Standing(reg, judges=[S.who_has(j) for j in judges], audience="gw")
        s._s["killed"][FP] = "x"
        case = {"agent": FP, "purpose": "", "verdict": "release", "reason": "r",
                "audience": "gw", "issuedAt": now}
        for j in judges:
            case = T.vote(case, j)
        s.judge(case)

    def approval():
        b = B.Brakes(audience="gw", approvers=[me])
        a = b.approval(FP, "s", "t", {})
        req = b.waiting()[0]
        assert b.decide(B.sign_approval(req, "approve", k)) == "approved" and a

    def tools():
        Z.ToolPins(Z.sign({"servers": {"s": {"url": "https://s", "tools": [{"name": "t"}]}}}, k),
                   [me])

    def journal():
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            j = J.Journal(d + "/j", gateway="g", key=k)
            j.write(kind="call")
            return J.verify(d + "/j", j.checkpoint(), signer=me)

    def binding():
        i = I.NodeIdentity.from_key(k)
        b = I.sign_binding(i, FP, domain="d", sequence=1)
        return I.verify_binding(b, expected_node_id=i.node_id)

    def revocation():
        i = I.NodeIdentity.from_key(k)
        return I.verify_revocation(I.sign_revocation(i, "x"), i.node_id)

    def ticket():
        i = I.NodeIdentity.from_key(k)
        t = D.mint(k, origin_node=i.node_id, origin_domain="o", audience="d", agent_id=1,
                   chain_id=1, footprint=FP, asserted_tier="A1xH0", scope="s", task={})
        return D.admit(t, audience="d", self_node_id="0x1", origin_is_peer=True).problems

    def charter():
        c = C.sign_charter(k, C.MemberSet(C.cluster_id_from_name("c"), [FP]), epoch=1,
                           policy_hash="0x" + "00" * 32)
        return C.verify_charter(c, expected_authority=S.who_has(k))

    def link():
        return TD.verify_chain([TD.grant(k, delegator="a", delegate="b", scopes=["s"])],
                               keys={"a": S.who_has(k)})

    def credential():
        c = SL.mint(k, agent_id=1, chain_id=1, footprint=FP, tier="A1xH0",
                    mcp_method="tools/call", mcp_name="t")
        return SL.verify(c, mcp_method="tools/call", mcp_name="t", expected_signer=me)

    def manifest():
        m = SC.sign_manifest(k, SC.ToolManifest(server="s", version="1", tools=[]))
        assert SC.SupplyChainVerifier(trusted_publishers={me}).verify_signature(m)

    def mandate():
        return M.refusal(M.sign(k, agent=FP, scope=["*"], not_after=now + 60, mandate_id="m"),
                         footprint=FP, scope="x", signers={me})

    def route():
        import test_transport as TT
        return X.verify_receipt(X.sign_receipt(k, TT._r()))

    def receipt():
        import test_receipts as TR
        t, chain = TR._task(), TR._chain()
        r = R.sign_receipt(k, R.build_receipt(t, chain, {"x": 1}))
        r = R.accept_receipt(k2, r, 1)
        return R.verify_receipt(r, t, chain, expected_payee_address=S.who_has(k))
    return {f.__name__: attempt(f) for f in (
        purpose, judgment, approval, tools, journal, binding, revocation, ticket, charter, link,
        credential, manifest, mandate, route, receipt)}


def test_every_document_can_be_signed_with_a_hybrid_key(monkeypatch):
    assert not {k: v for k, v in documents(KEY, OTHER).items() if v}
    assert not {k: v for k, v in documents(A, "0x" + "33" * 32).items() if v}, "as before"
    monkeypatch.setenv("XCP_PQ", "require")
    assert not {k: v for k, v in documents(KEY, OTHER).items() if v}
    taken = [k for k, v in documents(A, "0x" + "33" * 32).items() if not v]
    assert not taken, f"XCP_PQ=require took a classical signature for: {taken}"


def test_nothing_else_reads_or_makes_a_signature():
    """One place, so that one setting covers all of it."""
    for p in ROOT.rglob("*.py"):
        if {"tests", "node_modules", "examples", "scripts", "bench"} & set(p.relative_to(ROOT).parts) \
                or p.name == "signing.py":
            continue
        assert not re.search(r"Account\.(recover|sign)", p.read_text()), p


# ── sealed credentials ──

def test_a_sealed_credential_needs_both_schemes_to_be_broken(monkeypatch):
    from vault import sealed as V
    priv, pub = V.generate_recipient_key()
    assert pub.to_dict()["alg"] == "X25519MLKEM768" and pub == V.seal_public_from_private(priv)
    blob = V.seal("sk_live", pub, "ctx")
    assert V.unseal(blob, priv, pub, "ctx") == "sk_live"
    with pytest.raises(V.SealError):
        V.unseal(blob, priv, pub, "other")
    d = lambda x: base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))        # noqa: E731
    e = V._b64
    raw, p2 = d(priv), d(V.generate_recipient_key()[0])
    for half in (raw[:32] + p2[32:], p2[:32] + raw[32:]):
        with pytest.raises(V.SealError):
            V.unseal(blob, e(half), pub, "ctx")
    body = json.loads(d(blob))
    other = json.loads(d(V.seal("x", pub, "ctx")))
    for k in ("epk", "kem", "n", "ct"):
        with pytest.raises(V.SealError):
            V.unseal(e(json.dumps({**body, k: other[k]}).encode()), priv, pub, "ctx")
    # A key from before still opens what was sealed to it, and neither kind passes as the other.
    old = e(raw[:32])
    old_pub = V.seal_public_from_private(old)
    v1 = V.seal("sk_old", old_pub)
    assert old_pub.to_dict() == {"alg": "X25519", "version": 1, "publicKey": e(d(old_pub.public_b64))}
    assert V.unseal(v1, old, old_pub) == "sk_old"
    for b, k, p in ((v1, priv, pub), (blob, old, old_pub)):
        with pytest.raises(V.SealError):
            V.unseal(b, k, p, "ctx")
    monkeypatch.setenv("XCP_PQ", "require")
    with pytest.raises(V.SealError, match="not post-quantum"):
        V.seal("x", old_pub)
    assert V.unseal(V.seal("x", pub), priv, pub) == "x"


def test_a_blob_sealed_before_this_version_still_opens():
    from vault import sealed as V
    priv = V._b64(bytes(range(32)))
    assert V.unseal(OLD_BLOB, priv, V.seal_public_from_private(priv), "c") == "sk_before"


OLD_BLOB = (
    "eyJ2IjoxLCJlcGsiOiI4N29OSWxYa1QybU9TXzVUZXVjamJaa3dVRmVHS3IzM05ZbkpoUzlKYkhVIiwi"
    "biI6IjNKM0lTeC1LNkh3ZnlVc3giLCJjdCI6InZ4UWd1WHppN2tIQzI3R2gyTDBOTkVWdl9DOHVmMmY5"
    "YVEifQ")


# ── connections ──

HAS_35 = ssl.OPENSSL_VERSION_INFO >= (3, 5)
needs_35 = pytest.mark.skipif(not HAS_35 and not os.getenv("XCP_REQUIRE_OPENSSL_35"),
                              reason="needs OpenSSL 3.5")


def python(code, **env):
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("XCP_", "OPENSSL"))}
    return subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True,
                          env={**clean, "PYTHONPATH": str(ROOT), **env})


CNF = str(ROOT / "protocol/openssl-pq.cnf")


@needs_35
def test_require_is_tried_and_not_assumed(tmp_path):
    ask = "from protocol import pq; print(pq.classical_tls())"
    assert "still accepts X25519" in python(ask).stdout
    assert python(ask, OPENSSL_CONF=CNF).stdout.strip() == ""
    lax = tmp_path / "lax.cnf"
    lax.write_text(Path(CNF).read_text().replace("Groups = ", "Groups = secp384r1:"))
    assert "still accepts secp384r1" in python(ask, OPENSSL_CONF=str(lax)).stdout


@needs_35
def test_the_self_test_needs_no_disk_and_leaves_nothing_open():
    r = python("import os, tempfile; from protocol import pq; tempfile.tempdir = '/nowhere'\n"
               "n = len(os.listdir('/proc/self/fd'))\n"
               "print([pq.classical_tls() for _ in range(3)], len(os.listdir('/proc/self/fd')) - n)",
               OPENSSL_CONF=CNF)
    assert r.stdout.strip() == "['', '', ''] 0", r.stdout + r.stderr


@needs_35
def test_a_gateway_does_not_start_on_a_promise_it_cannot_keep():
    go = "import core.gateway.xcp_gateway"
    me = S.who_has(KEY)
    r = python(go, XCP_PQ="require", XCP_MANDATE_SIGNERS=me)
    assert r.returncode and "TLS still accepts" in r.stderr
    r = python(go, XCP_PQ="require", OPENSSL_CONF=CNF, XCP_MANDATE_SIGNERS=S.address_of(me))
    assert r.returncode and "no post-quantum key" in r.stderr
    r = python(go, XCP_PQ="require", OPENSSL_CONF=CNF, XCP_MANDATE_SIGNERS=me, XCP_NODE_KEY=A)
    assert r.returncode and "XCP_NODE_KEY is not a hybrid key" in r.stderr
    assert "0x1111" not in r.stderr + r.stdout, "a secret was printed"
    r = python(go, XCP_PQ="require", OPENSSL_CONF=CNF, XCP_MANDATE_SIGNERS=me, XCP_NODE_KEY=KEY)
    assert not r.returncode, r.stderr


def certificates(d, kind, ca_kind=""):
    """A CA, a server and an agent, with one kind of key or a CA with another."""
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa
    now = datetime.datetime.now(datetime.timezone.utc)

    def make(cn, ca=None):
        k = (mldsa.MLDSA65PrivateKey.generate()
             if (kind if ca else ca_kind or kind) == "mldsa" else
             ec.generate_private_key(ec.SECP256R1()))
        name = lambda s: x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, s)])  # noqa: E731
        ck, cc = ca or (k, None)
        c = (x509.CertificateBuilder().subject_name(name(cn))
             .issuer_name(cc.subject if cc else name(cn)).public_key(k.public_key())
             .serial_number(x509.random_serial_number())
             .not_valid_before(now - datetime.timedelta(days=1))
             .not_valid_after(now + datetime.timedelta(days=2))
             .add_extension(x509.BasicConstraints(ca is None, None), True)
             .add_extension(x509.KeyUsage(True, False, False, False, False, ca is None, ca is None,
                                          False, False), True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ck.public_key()), False)
             .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
             .sign(ck, None if (ca_kind or kind) == "mldsa" else hashes.SHA256()))
        (d / f"{cn}.pem").write_bytes(c.public_bytes(ser.Encoding.PEM))
        (d / f"{cn}.key").write_bytes(k.private_bytes(
            ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
        from protocol.hashing import digest
        return (k, c), digest(c.public_bytes(ser.Encoding.DER))
    ca, _ = make("ca")
    make("server", ca)
    return make("agent", ca)[1]


@needs_35
@pytest.mark.parametrize("kind", ["classical", "mldsa"])
def test_an_agent_calls_a_tool_with_nothing_a_quantum_computer_breaks(tmp_path, kind):
    """And, with ML-DSA certificates, nothing at all that rests on a curve alone."""
    import httpx
    from test_shared import free, tool
    fp, port = certificates(tmp_path, kind), free()
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("XCP_", "OPENSSL"))}
    with tool() as (up, calls):
        p = subprocess.Popen(["sh", str(ROOT / "entrypoint.sh")], cwd=ROOT, text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={
            **clean, "ROLE": "gateway", "HOST": "127.0.0.1", "PORT": str(port),
            "PYTHONPATH": str(ROOT), "XCP_PQ": "require", "XCP_REGISTRAR": "mtls",
            "XCP_TLS_CERT": str(tmp_path / "server.pem"), "XCP_TLS_KEY": str(tmp_path / "server.key"),
            "XCP_CLIENT_CA_BUNDLE": str(tmp_path / "ca.pem"), "XCP_NODE_KEY": KEY,
            "XCP_MANDATE_SIGNERS": S.who_has(KEY), "XCP_UPSTREAMS": json.dumps({"s": up})})
        try:
            def client(curve=""):
                c = ssl.create_default_context(cafile=str(tmp_path / "ca.pem"))
                c.load_cert_chain(tmp_path / "agent.pem", tmp_path / "agent.key")
                if curve:
                    c.set_ecdh_curve(curve)
                return httpx.Client(base_url=f"https://localhost:{port}", verify=c, timeout=20)
            for _ in range(200):
                try:
                    client().get("/health")
                    break
                except httpx.TransportError:
                    assert p.poll() is None, p.stdout.read()
                    time.sleep(0.05)
            assert client().post("/v1/session/open", json={
                "footprint": fp, "agentId": 7, "tier": "A1xH0"}).status_code == 200
            for key, code in ((KEY, 200), (A, 403), (OTHER, 403)):
                m = M.sign(key, agent=fp, scope=["*"], not_after=int(time.time()) + 60,
                           mandate_id="m")
                r = client().post("/v1/a2t/call", json={"server": "s", "tool": "read"}, headers={
                    "xcp-agent-identity": f"7;8453;{fp}", "xcp-mandate": json.dumps(m)})
                assert r.status_code == code, r.text
            assert len(calls) == 1
            with pytest.raises(httpx.ConnectError):
                client("X25519").get("/health")
        finally:
            p.kill()
            p.communicate()


def test_the_tools_people_use(tmp_path):
    r = python("import sys; from protocol.signing import main; sys.exit(main(['keygen']))")
    key = r.stdout.strip()
    assert S.who_has(key) in r.stderr and key not in r.stderr
    up = "import sys; from protocol.signing import main; sys.exit(main(['upgrade']))"
    new = python(up, XCP_KEY=A).stdout.strip()
    assert S.address_of(S.who_has(new)) == S.who_has(A).lower()
    assert python(up, XCP_KEY=new).returncode == 1
    r = python("import sys; from protocol.pq import main; sys.exit(main())",
               XCP_MANDATE_SIGNERS=S.who_has(A), XCP_NODE_KEY=KEY)
    assert r.returncode == 1 and "1 of 1 have no post-quantum key" in r.stdout and KEY not in r.stdout


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
