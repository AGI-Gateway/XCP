"""
trial_workload.py — the pieces around a trial install, for scripts/trial-install.sh.

    prepare DIR IMAGE DIGEST   keys, certificates, signed tools and Helm values
    desk                       a tool server on 9001 and a security tool on 8443
    agent|revoke|revoked       calls the gateway the way an agent would, and checks it
    replicas IP IP             the same, to each of two gateways in turn

Everything it makes is thrown away with the cluster. Not for real use.
"""
from __future__ import annotations

import http.server
import json
import os
import secrets
import ssl
import sys
import threading
import time
from pathlib import Path

GATEWAY, DESK = "xcp-gateway", "desk.tools.svc.cluster.local"
REDIS = "redis.tools.svc.cluster.local"
TOOL = {"name": "read", "description": "Read an invoice.", "inputSchema": {"type": "object"}}


def prepare(d: Path, image: str, digest_: str) -> None:
    import datetime as dt
    import yaml
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from protocol.signing import generate, who_has
    from protocol import mandate as M
    from protocol.hashing import digest
    from trust import toolpins as P

    now = dt.datetime.now(dt.timezone.utc)

    def cert(name, issuer=None, dns=()):
        key = ec.generate_private_key(ec.SECP256R1())
        who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        ikey, icert = issuer or (key, None)
        b = (x509.CertificateBuilder().subject_name(who)
             .issuer_name(icert.subject if icert else who).public_key(key.public_key())
             .serial_number(x509.random_serial_number())
             .not_valid_before(now - dt.timedelta(minutes=5))
             .not_valid_after(now + dt.timedelta(days=1))
             .add_extension(x509.BasicConstraints(ca=not issuer, path_length=None), True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                 ikey.public_key()), False)
             .add_extension(x509.KeyUsage(True, False, False, False, False, not issuer,
                                          not issuer, False, False), True))
        if dns:
            b = b.add_extension(x509.SubjectAlternativeName(
                [x509.DNSName(n) for n in dns]), False)
        c = b.sign(ikey, hashes.SHA256())
        (d / f"{name}.crt").write_bytes(c.public_bytes(ser.Encoding.PEM))
        (d / f"{name}.key").write_bytes(key.private_bytes(
            ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
        return key, c

    ca = cert("ca")
    cert("tls", ca, [GATEWAY])
    cert("desk", ca, [DESK])
    cert("redis", ca, [REDIS])
    fp = digest(cert("agent", ca)[1].public_bytes(ser.Encoding.DER))
    sponsor, approver, node = (generate() for _ in range(3))       # hybrid keys
    url = f"http://{DESK}:9001/mcp"
    (d / "tools.json").write_text(json.dumps(P.sign(
        {"servers": {"crm": {"url": url, "tools": [TOOL]}}}, approver)))
    (d / "policy.txt").write_text("* MAY mcp:tools/* [reversible]\n")
    (d / "node").write_text(node)
    (d / "token").write_text(secrets.token_hex(32))
    (d / "redis-password").write_text(password := secrets.token_hex(24))
    (d / "redis-url").write_text(f"rediss://:{password}@{REDIS}:6379/0"
                                 "?ssl_ca_certs=/etc/xcp/tls/ca.crt")
    (d / "agent.json").write_text(json.dumps({"footprint": fp, "mandate": M.sign(
        sponsor, agent=fp, scope=["mcp:tools/*"],
        not_after=int(time.time()) + 3600, mandate_id="trial")}))
    ns = lambda n: {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": n}}}
    (d / "values.yaml").write_text(yaml.safe_dump({
        "image": {"repository": image, "digest": digest_},
        "gateway": {"upstreams": {"crm": url}},
        # Nothing here rests on an elliptic curve alone but the certificates.
        "postQuantum": "require",
        "authority": {"mandateSigners": [who_has(sponsor)]},
        "production": {
            "toolApprovers": [who_has(approver)], "storage": {"size": "100Mi"},
            "siem": {"url": f"https://{DESK}:8443/xcp", "caInTlsSecret": True},
            "network": {
                "clients": [{"podSelector": {"matchLabels": {"xcp-client": "yes"}}}],
                "destinations": [{"to": [ns("tools")], "ports": [
                    {"port": 9001, "protocol": "TCP"}, {"port": 8443, "protocol": "TCP"},
                    {"port": 6379, "protocol": "TCP"}]}]}}}))


def desk() -> None:
    records: list = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path == "/xcp":
                if self.headers.get("Authorization") != f"Bearer {os.environ['TOKEN']}":
                    return self.answer(401, {})
                records.extend(body)
                return self.answer(200, {})
            self.answer(200, {"result": {"tools": [TOOL]} if body["method"] == "tools/list"
                              else {"content": [{"type": "text", "text": "Invoice 42: paid"}]}})

        def do_GET(self):
            self.answer(200, records)

        def answer(self, code, obj):
            out = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    tls = http.server.ThreadingHTTPServer(("", 8443), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/pki/desk.crt", "/pki/desk.key")
    tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
    threading.Thread(target=tls.serve_forever, daemon=True).start()
    http.server.ThreadingHTTPServer(("", 9001), H).serve_forever()


def replicas() -> None:
    """Name each gateway by address, so both are really asked."""
    import httpx
    me = json.loads(Path("/pki/agent.json").read_text())
    ctx = ssl.create_default_context(cafile="/pki/ca.crt")
    ctx.load_cert_chain("/pki/agent.crt", "/pki/agent.key")
    one, two = (httpx.Client(base_url=f"https://{ip}:8080", verify=ctx, timeout=20)
                for ip in sys.argv[2:4])
    h = {"XCP-Agent-Identity": f"7;8453;{me['footprint']}", "Idempotency-Key": "trial-1",
         "XCP-Mandate": json.dumps(me["mandate"])}

    def post(what, c, path, body, code, headers=h):
        r = c.post(path, json=body, headers=headers, extensions={"sni_hostname": GATEWAY})
        print(f"{'ok  ' if r.status_code == code else 'FAIL'} {what}: {r.status_code} "
              f"{r.text[:160]}", flush=True)
        if r.status_code != code:
            raise SystemExit(1)
        return r
    session = {"footprint": me["footprint"], "agentId": 7, "tier": "A1xH0"}
    read = {"server": "crm", "tool": "read", "arguments": {"id": "42"}}
    post("a session opened on the first", one, "/v1/session/open", session, 200)
    first = post("a call on the first", one, "/v1/a2t/call", read, 200)
    again = post("the same key on the second", two, "/v1/a2t/call", read, 200)
    if "idempotent-replayed" in first.headers or "idempotent-replayed" not in again.headers:
        raise SystemExit("FAIL the second gateway made the call again")
    print("ok   the tool heard it once")
    fresh = {k: v for k, v in h.items() if k != "Idempotency-Key"}
    post("a new call on the second", two, "/v1/a2t/call", read, 200, fresh)
    post("a person revokes the agent on the second", two, "/admin/revoke",
         {"footprint": me["footprint"]}, 200, {"Authorization": f"Bearer {os.environ['TOKEN']}"})
    post("the first refuses it", one, "/v1/a2t/call", read, 401, fresh)
    post("and will not open a session", one, "/v1/session/open", session, 403)


def agent() -> None:
    import httpx
    me = json.loads(Path("/pki/agent.json").read_text())
    ctx = ssl.create_default_context(cafile="/pki/ca.crt")
    ctx.load_cert_chain("/pki/agent.crt", "/pki/agent.key")
    c = httpx.Client(base_url=f"https://{GATEWAY}:8080", verify=ctx, timeout=20)
    h = {"XCP-Agent-Identity": f"7;8453;{me['footprint']}",
         "XCP-Mandate": json.dumps(me["mandate"])}

    def expect(what, r, code):
        print(f"{'ok  ' if r.status_code == code else 'FAIL'} {what}: {r.status_code} "
              f"{r.text[:160]}", flush=True)
        if r.status_code != code:
            raise SystemExit(1)
    opened = lambda: c.post("/v1/session/open", json={
        "footprint": me["footprint"], "agentId": 7, "tier": "A1xH0"})
    if sys.argv[1] == "revoke":
        return expect("a person revokes the agent", c.post(
            "/admin/revoke", json={"footprint": me["footprint"]},
            headers={"Authorization": f"Bearer {os.environ['TOKEN']}"}), 200)
    if sys.argv[1] == "revoked":
        return expect("it is still shut out after the restart", opened(), 403)
    call = lambda tool: c.post("/v1/a2t/call", headers=h, json={
        "server": "crm", "tool": tool, "arguments": {"id": "42"}})
    expect("a call before a session is refused", call("read"), 401)
    expect("a certificate opens a session", opened(), 200)
    expect("an approved tool runs", call("read"), 200)
    expect("an unapproved tool is refused", call("delete"), 403)
    expect("no admin access without the token", c.get("/admin/alerts"), 401)


if __name__ == "__main__":
    if sys.argv[1] == "prepare":
        prepare(Path(sys.argv[2]), sys.argv[3], sys.argv[4])
    else:
        {"desk": desk, "replicas": replicas}.get(sys.argv[1], agent)()
