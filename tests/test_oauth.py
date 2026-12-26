"""
test_oauth.py — certificate-bound OAuth, over real TLS.

The gateway is started by entrypoint.sh in the production profile, with its own
CA, and called by clients holding real certificates. Mocking the certificate
would test everything except the thing that was missing.
"""
from __future__ import annotations

import datetime as dt
import http.server
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import jwt
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from eth_account import Account

from protocol import mandate as M
from protocol.hashing import digest
from trust import oauth as O, purpose as P, standing as S

TENANT = "11111111-2222-3333-4444-555555555555"
ISS = f"https://login.microsoftonline.com/{TENANT}/v2.0"
AUD, KID = "gateway-app", "k1"
SIGNER = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)
HUMAN, SPONSOR, JUDGES = "0x" + "11" * 32, "0x" + "66" * 32, ["0x" + d * 64 for d in "345"]
PEM = ser.Encoding.PEM


def cert(name, issuer=None, ca=False):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(subject)
         .issuer_name(issuer[0].subject if issuer else subject)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(days=1))
         .not_valid_after(now + dt.timedelta(days=2))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
         .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
             (issuer[1] if issuer else key).public_key()), False)
         .add_extension(x509.KeyUsage(True, False, False, False, False, ca, ca,
                                      False, False), True))
    return b.sign(issuer[1] if issuer else key, hashes.SHA256()), key


def write(d, name, pair):
    (d / f"{name}.pem").write_bytes(pair[0].public_bytes(PEM))
    (d / f"{name}.key").write_bytes(pair[1].private_bytes(
        PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    return pair[0].public_bytes(ser.Encoding.DER)


def token(der, key=SIGNER, kid=KID, alg="RS256", drop=(), **over):
    now = int(time.time())
    c = {"iss": ISS, "aud": AUD, "sub": "agent", "tid": TENANT, "azp": "app-1",
         "iat": now, "nbf": now, "exp": now + 3600, "idtyp": "app",
         "roles": ["XCP.Heaven"], "cnf": {"x5t#S256": O.thumbprint(der)}, **over}
    for k in drop:
        c.pop(k)
    return jwt.encode(c, key, algorithm=alg, headers={"kid": kid})


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")
    ca = cert("agents-ca", ca=True)
    write(d, "ca", ca)
    write(d, "server", cert("localhost", ca))
    a, b = write(d, "a", cert("agent-a", ca)), write(d, "b", cert("agent-b", ca))
    write(d, "stranger", cert("stranger", cert("other-ca", ca=True)))
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(SIGNER.public_key()))
    (d / "jwks.json").write_text(json.dumps(
        {"keys": [{**jwk, "kid": KID, "use": "sig"}]}))
    return {"dir": d, "a": a, "b": b}


# ── the verifier ──

@pytest.fixture
def v(world):
    return O.from_env({"XCP_ENTRA_TENANT": TENANT, "XCP_OAUTH_AUDIENCE": AUD,
                       "XCP_OAUTH_JWKS": str(world["dir"] / "jwks.json")})


def test_a_bound_token_is_accepted_under_either_scheme(v, world):
    for scheme in ("Bearer", "mtls_pop", "MTLS_POP"):
        g = v.verify(f"{scheme} {token(world['a'])}", world["a"])
        assert g.heaven and not g.human and g.client == "app-1"
    v1 = token(world["a"], iss=f"https://sts.windows.net/{TENANT}/")
    assert v.verify(f"Bearer {v1}", world["a"]).heaven


NOW = int(time.time())


@pytest.mark.parametrize("why,kw", [
    ("different certificate", {"_present": "b"}),
    ("no client certificate", {"_present": None}),
    ("not bound", {"drop": ("cnf",)}),
    ("not bound", {"cnf": {"jkt": "x"}}),
    ("not bound", {"cnf": "x5t#S256"}),
    ("another audience", {"aud": "graph"}),
    ("another issuer", {"iss": "https://evil.example"}),
    ("another issuer", {"iss": ISS.replace("5555", "6666")}),
    ("another tenant", {"tid": "x"}),
    ("another tenant", {"drop": ("tid",)}),
    ("expired", {"iat": NOW - 7200, "nbf": NOW - 7200, "exp": NOW - 3600}),
    ("not valid yet", {"nbf": NOW + 3600}),
    ("longer than a day", {"exp": NOW + 90 * 86400}),
    ("times are malformed", {"iat": True}),
    ("signature or claims", {"key": OTHER}),
    ("signature or claims", {"drop": ("exp",)}),
    ("unknown key", {"kid": "k2"}),
    ("algorithm", {"key": "s" * 40, "alg": "HS256"}),
    ("algorithm", {"key": None, "alg": "none"}),
])
def test_refusals(v, world, why, kw):
    kw = dict(kw)
    present = kw.pop("_present", "a")
    with pytest.raises(O.OAuthError, match=why):
        v.verify("Bearer " + token(world["a"], **kw),
                 world[present] if present else None)


def test_junk_is_refused_not_crashed_on(v, world):
    for h in ("", "Bearer", "Bearer x", "Basic abc", "Bearer a.b.c",
              "Bearer " + "x" * 20000):
        with pytest.raises(O.OAuthError):
            v.verify(h, world["a"])


def test_heaven_needs_the_role_and_a_person_needs_scp(v, world):
    look = lambda **k: v.verify("Bearer " + token(world["a"], **k), world["a"])
    assert not look(roles=["Reader"]).heaven
    assert not look(roles="XCP.Heaven").heaven
    assert look(roles=[], scp="read XCP.Heaven", idtyp="user") == \
        O.Grant(ISS, "agent", "app-1", human=True, heaven=True)
    assert not look(scope="openid").human


def test_the_check_tells_right_settings_from_wrong_ones(world):
    env = {"XCP_ENTRA_TENANT": TENANT, "XCP_OAUTH_AUDIENCE": AUD,
           "XCP_OAUTH_JWKS": str(world["dir"] / "jwks.json")}
    asked = []

    def provider(**over):
        def get(url):
            asked.append(url)
            return {"issuer": ISS, "jwks_uri": env["XCP_OAUTH_JWKS"], **over}
        return get
    run = lambda *a, **k: O.check(env, *a, get=provider(**k))  # noqa: E731
    failed = lambda lines: [w for ok, w in lines if not ok]  # noqa: E731
    assert not failed(run()) and not failed(run(token(world["a"]), world["a"]))
    assert asked[0] == ISS + "/.well-known/openid-configuration"
    assert "calls itself" in failed(run(issuer="https://evil.example"))[0]
    assert "publishes its keys" in failed(run(jwks_uri="https://elsewhere"))[0]
    assert "different certificate" in failed(run(token(world["a"]), world["b"]))[0]
    assert "not bound" in failed(run(token(world["a"], drop=("cnf",)), world["a"]))[0]
    assert "does not carry the role" in failed(run(token(world["a"], roles=[]), world["a"]))[0]
    secret = token(world["a"])
    assert secret not in str(run(secret, world["b"]))
    assert "not configured" in failed(O.check({}))[0]
    gone = O.check(env, get=lambda url: (_ for _ in ()).throw(OSError()))
    assert "could not read" in failed(gone)[0]


def test_half_a_configuration_is_refused():
    assert O.from_env({}) is None
    assert O.from_env({"XCP_OIDC_ISSUER": "https://i"}) is None
    for env in ({"XCP_ENTRA_TENANT": "common", "XCP_OAUTH_AUDIENCE": "a"},
                {"XCP_ENTRA_TENANT": TENANT, "XCP_OAUTH_JWKS": __file__},
                {"XCP_ENTRA_TENANT": TENANT, "XCP_OIDC_ISSUER": "https://i"},
                {"XCP_OAUTH_AUDIENCE": "a", "XCP_OIDC_ISSUER": "https://i"},
                {"XCP_OAUTH_AUDIENCE": "a", "XCP_OIDC_ISSUER": "https://i",
                 "XCP_OAUTH_JWKS": "http://i/keys"}):
        with pytest.raises(O.OAuthError):
            O.from_env(env)


def test_keys_rotate_without_stalling_and_are_forgotten_if_stale(tmp_path):
    f, t = tmp_path / "k.json", [1000.0]
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(SIGNER.public_key()))
    put = lambda *kids: f.write_text(json.dumps(
        {"keys": [{**jwk, "kid": k} for k in kids]}))
    put("old")
    keys = O.Keys(str(f), clock=lambda: t[0])
    put("old", "new")
    assert keys.get("new") is None, "not re-read within a minute"
    t[0] += O.RETRY + 1
    keys.get("new")
    for _ in range(100):
        if keys.get("new"):
            break
        time.sleep(0.02)
    assert keys.get("new") is not None
    f.write_text("broken")
    t[0] += O.REFRESH + 1
    assert keys.get("old") is not None, "an outage does not drop keys at once"
    t[0] += O.FORGET
    assert keys.get("old") is None


# ── the gateway, over real TLS ──

class Upstream(http.server.BaseHTTPRequestHandler):
    seen: list = []

    def do_POST(self):
        self.rfile.read(int(self.headers["content-length"]))
        Upstream.seen.append(dict(self.headers))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *a):
        pass


class Caller:
    """
    One request per connection, each from its own loopback address: the ordinary
    rate limiter keys refused callers on their address and is not under test here.
    """
    count = 1

    def __init__(self, port, ctx):
        self.port, self.ctx = port, ctx

    def _send(self, method, path, **k):
        Caller.count += 1
        via = httpx.HTTPTransport(verify=self.ctx,
                                  local_address=f"127.0.{Caller.count // 250}."
                                                f"{Caller.count % 250 + 2}")
        with httpx.Client(base_url=f"https://localhost:{self.port}", transport=via,
                          timeout=10) as c:
            return c.request(method, path, **k)

    def get(self, path, **k):
        return self._send("GET", path, **k)

    def post(self, path, **k):
        return self._send("POST", path, **k)


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start(world, d, registrar):
    up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    rec = json.loads(json.dumps(P.TEMPLATE[0]))
    rec.update(agents=[digest(world["a"])], notAfter=int(time.time()) + 3600)
    (d / "purposes.json").write_text(json.dumps([P.sign(rec, HUMAN)]))
    (d / "reach.json").write_text('{"tool:vault.*": "heaven"}')
    (d / "ok.policy").write_text("* MAY mcp:tools/* [reversible]\n")
    pki, port = world["dir"], free()
    addr = lambda k: Account.from_key(k).address
    env = {**os.environ, "ROLE": "gateway", "HOST": "127.0.0.1", "PORT": str(port),
           "PYTHONPATH": str(ROOT), "XCP_PROFILE": "production",
           "XCP_POSTURE": "enforce", "XCP_SECURITY": "1", "XCP_ADMIN_TOKEN": "adm",
           "XCP_MANDATE_SIGNERS": addr(SPONSOR), "XCP_REGISTRAR": registrar, "XCP_GATEWAY_ID": "gw-t",
           "XCP_TLS_CERT": str(pki / "server.pem"), "XCP_TLS_KEY": str(pki / "server.key"),
           "XCP_CLIENT_CA_BUNDLE": str(pki / "ca.pem"),
           "XCP_ENTRA_TENANT": TENANT, "XCP_OAUTH_AUDIENCE": AUD,
           "XCP_OAUTH_JWKS": str(pki / "jwks.json"),
           "XCP_PURPOSES": str(d / "purposes.json"),
           "XCP_PURPOSE_SIGNERS": addr(HUMAN), "XCP_REACH": str(d / "reach.json"),
           "XCP_JUDGES": ",".join(map(addr, JUDGES)),
           "XCP_STANDING_STATE": str(d / "state.json"),
           "XCP_JOURNAL": str(d / "journal.jsonl"),
           "XCP_UPSTREAMS": json.dumps(
               {"vault": f"http://127.0.0.1:{up.server_port}/mcp"})}
    log = open(d / "log", "w+")
    p = subprocess.Popen(["sh", str(ROOT / "entrypoint.sh")], cwd=ROOT, env=env,
                         stdout=log, stderr=subprocess.STDOUT)

    def client(name=None, version=None):
        ctx = ssl.create_default_context(cafile=str(pki / "ca.pem"))
        if name:
            ctx.load_cert_chain(pki / f"{name}.pem", pki / f"{name}.key")
        if version:
            ctx.maximum_version = version
        return Caller(port, ctx)
    for _ in range(150):
        try:
            if client().get("/health").status_code == 200:
                return p, client, up
        except httpx.HTTPError:
            time.sleep(0.1)
    p.kill()
    log.seek(0)
    raise RuntimeError(log.read()[-3000:])


@pytest.fixture(scope="module")
def node(world, tmp_path_factory):
    p, client, up = start(world, tmp_path_factory.mktemp("gw"), "oidc")
    yield client
    p.terminate()
    p.wait()
    up.shutdown()


def headers(der, tok=None):
    h = {"XCP-Agent-Identity": f"7;8453;{digest(der)}", "XCP-Purpose": "invoice-triage",
         "XCP-Mandate": json.dumps(M.sign(
             SPONSOR, agent=digest(der), scope=["mcp:tools/invoice.*"],
             not_after=int(time.time()) + 60, mandate_id="m"))}
    return {**h, "Authorization": f"mtls_pop {tok}"} if tok else h


CALL = {"server": "vault", "tool": "invoice.read", "arguments": {}}


def test_the_whole_road_to_heaven(world, node):
    a, der = node("a"), world["a"]
    me = {"footprint": digest(der), "agentId": 7, "tier": "A2xH2"}
    call = lambda c, h: c.post("/v1/a2t/call", json=CALL, headers=h)
    opened = lambda c, tok=None, body=me: c.post(
        "/v1/session/open", json=body,
        headers={"Authorization": f"Bearer {tok}"} if tok else {})

    # In production nothing opens without the identity provider's word.
    assert opened(node()).status_code == 403
    assert "bound token" in opened(a).json()["error"]
    assert "different certificate" in opened(a, token(world["b"])).json()["error"]
    assert "footprint" in opened(node("b"), token(world["b"])).json()["error"]
    r = opened(a, token(der))
    assert r.status_code == 200 and r.json()["tier"] == "A1xH0", r.text
    r = opened(a, token(der, scp="user", idtyp="user"))
    assert r.json()["tier"] == "A1xH2", "a signed-in person raises the human leg"

    # Everything is in order except the vote, so Heaven's tool is out of reach.
    good = headers(der, token(der))
    r = call(a, good)
    assert r.status_code == 403 and "above the reach of hearth" in r.text, r.text

    case = {"audience": "gw-t", "agent": digest(der), "purpose": "invoice-triage",
            "verdict": "heaven", "reason": "clean", "issuedAt": int(time.time())}
    for k in JUDGES:
        case = S.vote(case, k)
    assert a.post("/v1/standing/judge", json=case).json() == {"applied": "heaven"}

    # The vote is not enough without the token, or without the role.
    for h in (headers(der), headers(der, token(der, roles=["Reader"]))):
        assert "above the reach of hearth" in call(a, h).text
    r = call(a, good)
    assert r.status_code == 200, r.text
    assert json.loads(Upstream.seen[-1]["XCP-Agent-Background"])["standing"] == "heaven"
    assert not any("authorization" == k.lower() for k in Upstream.seen[-1]), \
        "the caller's token must not reach the tool"

    # A thief with the footprint and the token, but its own certificate.
    r = call(node("b"), good)
    assert r.status_code == 401 and "not the certificate" in r.text
    r = call(node("b"), {**good, "XCP-Agent-Identity": f"7;8453;{digest(world['b'])}"})
    assert r.status_code == 401 and "different certificate" in r.text
    assert r.headers["www-authenticate"].startswith("Bearer")
    assert call(node(), good).status_code == 401
    # An older protocol can change certificates mid-connection, so it proves nothing.
    assert call(node("a", ssl.TLSVersion.TLSv1_2), good).status_code == 401
    assert call(a, good).status_code == 200

    # Heaven or not, an agent may not write its own permissions, or borrow them.
    own = M.sign("0x" + "77" * 32, agent=digest(der), scope=["*"],
                 not_after=int(time.time()) + 60, mandate_id="own")
    lent = json.loads(headers(world["b"])["XCP-Mandate"])
    for m, why in ((own, "does not trust"), (lent, "another agent"),
                   ({**own, "signature": ""}, "not signed")):
        r = call(a, {**good, "XCP-Mandate": json.dumps(m)})
        assert r.status_code == 403 and why in r.text, r.text

    # A person's off switch still wins, and the agent cannot undo it.
    r = a.post("/admin/revoke", json={"footprint": digest(der)},
               headers={"Authorization": "Bearer adm"})
    assert r.json()["revoked"]
    assert call(a, good).status_code == 401
    assert "revoked" in opened(a, token(der)).json()["error"]


def test_a_certificate_from_another_ca_never_connects(node):
    with pytest.raises(httpx.HTTPError):
        node("stranger").get("/health")


def test_the_gateway_itself_grades_as_heaven(node):
    from connectors.authtier import from_metadata
    meta = node().get("/.well-known/oauth-protected-resource").json()
    assert meta["authorization_servers"] == [ISS]
    assert from_metadata(meta).tier == "heaven"


def test_production_with_only_your_own_ca(world, tmp_path):
    p, client, up = start(world, tmp_path, "mtls")
    try:
        body = {"footprint": digest(world["a"]), "agentId": 7, "tier": "A2xH2"}
        r = client("a").post("/v1/session/open", json=body)
        assert r.status_code == 200 and r.json()["tier"] == "A1xH0", r.text
        assert client("b").post("/v1/session/open", json=body).status_code == 403
        assert client().post("/v1/session/open", json=body).status_code == 403
    finally:
        p.terminate()
        p.wait()
        up.shutdown()


def test_tls_without_a_way_to_check_callers_does_not_start():
    for have in ({}, {"XCP_TLS_KEY": "k"}):
        r = subprocess.run(["sh", str(ROOT / "entrypoint.sh")], cwd=ROOT,
                           env={"PATH": os.environ["PATH"], "ROLE": "gateway",
                                "XCP_TLS_CERT": "c", **have},
                           capture_output=True, text=True, timeout=20)
        assert r.returncode and "XCP_TLS_CERT needs" in r.stderr


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
