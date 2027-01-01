"""
The compiled gateway over TCP and over QUIC, on a good network and on poor ones.

    sudo python3 bench/quic.py            needs Linux, root, Go, and tc with netem
    python3 bench/quic.py --here          on this machine alone, to see that it works

Client and gateway run in two network namespaces joined by a virtual cable. netem delays
packets on both ends and drops some of them. Both ways carry the same call, judged by the
same gateway: TLS 1.3 over TCP with HTTP/1.1, a connection for each call in progress, and
HTTP/3 with one connection for all of them.
"""
from __future__ import annotations

import datetime
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from protocol import mandate as M  # noqa: E402
from protocol.hashing import digest  # noqa: E402

#: name, round trip in ms, loss on each side in %
NETWORKS = [("same data centre", 1, 0), ("across a continent", 40, 0),
            ("mobile", 80, 1), ("poor mobile", 120, 3)]
KEY = "0x" + "51" * 32
HERE, THERE = "10.77.0.1", "10.77.0.2"


def run(*a, **k):
    return subprocess.run(a, check=True, capture_output=True, text=True, **k).stdout


def certificates(d: Path) -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as s
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    now, made = datetime.datetime.now(datetime.timezone.utc), {}
    for n in ("ca", "gateway", "agent"):
        k = ec.generate_private_key(ec.SECP256R1())
        ck, issuer = made.get("ca", (k, None))
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, n)])
        c = (x509.CertificateBuilder().subject_name(name)
             .issuer_name(issuer.subject if issuer else name).public_key(k.public_key())
             .serial_number(x509.random_serial_number())
             .not_valid_before(now - datetime.timedelta(days=1))
             .not_valid_after(now + datetime.timedelta(days=1))
             .add_extension(x509.BasicConstraints(n == "ca", None), True)
             .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
             .add_extension(x509.KeyUsage(n != "ca", False, False, False, False, n == "ca",
                                          n == "ca", False, False), True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                 ck.public_key()), False)
             .sign(ck, hashes.SHA256()))
        made[n] = k, c
        (d / f"{n}.pem").write_bytes(c.public_bytes(s.Encoding.PEM))
        (d / f"{n}.key").write_bytes(k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8,
                                                     s.NoEncryption()))
    return digest(made["agent"][1].public_bytes(s.Encoding.DER))


def cable(at):
    for ns in ("xcpa", "xcpg"):
        run("ip", "netns", "add", ns)
    run("ip", "link", "add", "va", "netns", "xcpa", "type", "veth", "peer", "name", "vg",
        "netns", "xcpg")
    for ns, dev, ip in (("xcpa", "va", HERE), ("xcpg", "vg", THERE)):
        run(*at(ns, "ip", "addr", "add", ip + "/24", "dev", dev))
        run(*at(ns, "ip", "link", "set", dev, "up"))
        run(*at(ns, "ip", "link", "set", "lo", "up"))


def main() -> int:
    from eth_account import Account
    here = "--here" in sys.argv
    d = Path(tempfile.mkdtemp())
    fp = certificates(d)
    go = ROOT / "core" / "fastpath"
    env = {**os.environ, "CGO_ENABLED": "0", "GOPROXY": "off"}
    run("go", "build", "-o", str(d / "xcp-fast"), ".", cwd=go, env=env)
    run("go", "test", "-c", "-o", str(d / "client"), ".", cwd=go, env=env)
    client = lambda **p: {"XCP_POOR": json.dumps(p)}                    # noqa: E731
    at = lambda ns, *a: list(a) if here else ["ip", "netns", "exec", ns, *a]    # noqa: E731
    there = "127.0.0.1" if here else THERE
    procs = []
    try:
        if not here:
            cable(at)
        procs.append(subprocess.Popen(
            at("xcpg", str(d / "client"), "-test.run", "PoorNetwork", "-test.timeout", "0"),
            env={**env, **client(Listen="127.0.0.1:9000")}))
        procs.append(subprocess.Popen(
            at("xcpg", sys.executable, "-m", "core.fastpath.launch"), cwd=ROOT, env={
                **env, "PYTHONPATH": str(ROOT), "XCP_FAST_BINARY": str(d / "xcp-fast"),
                "XCP_REGISTRAR": "mtls", "XCP_CLIENT_CA_BUNDLE": str(d / "ca.pem"),
                "XCP_TLS_CERT": str(d / "gateway.pem"), "XCP_TLS_KEY": str(d / "gateway.key"),
                "XCP_JOURNAL": str(d / "journal"), "XCP_RATE_LIMIT": "0", "XCP_LOOP_LIMIT": "0",
                "XCP_MANDATE_SIGNERS": Account.from_key(KEY).address, "PORT": "8080",
                "XCP_QUIC_PORT": "8080", "XCP_UPSTREAMS": '{"s": "http://127.0.0.1:9000/mcp"}'}))
        time.sleep(3)
        all_ = {}
        for name, rtt, loss in [("this machine", 0, 0)] if here else NETWORKS:
            for ns, dev in () if here else (("xcpa", "va"), ("xcpg", "vg")):
                run(*at(ns, "tc", "qdisc", "replace", "dev", dev, "root", "netem", "limit", "10000",
                        "delay", f"{rtt / 2}ms", *(["loss", f"{loss}%"] if loss else [])))
            mandate = M.sign(KEY, agent=fp, scope=["mcp:tools/*"],
                             not_after=int(time.time()) + 3600, mandate_id="m")
            out = run(*at("xcpa", str(d / "client"), "-test.run", "PoorNetwork",
                          "-test.timeout", "0"), env={**env, **client(
                          TCP=f"{there}:8080", QUIC=f"{there}:8080", CA=str(d / "ca.pem"),
                          Cert=str(d / "agent.pem"), Key=str(d / "agent.key"),
                          Headers={"XCP-Mandate": json.dumps(mandate)}, Cold=400, Rounds=150,
                          Parallel=10, Body=json.dumps({"server": "s", "tool": "read",
                                                        "arguments": {"q": "x" * 200}}))})
            got = json.loads(next(x for x in out.splitlines() if x.startswith("RESULT "))[7:])
            all_[name] = got
            print(f"\n{name}: {rtt} ms there and back, {loss}% lost each way; "
                  f"{got.pop('failed')} calls failed")
            for what, r in got.items():
                print(f"  {what:40} n={r['n']:5}  p50 {r['p50']:7.1f}  p95 {r['p95']:7.1f}  "
                      f"p99 {r['p99']:7.1f}  max {r['max']:7.1f} ms", flush=True)
        print("\nJSON", json.dumps(all_))
    finally:
        for p in procs:
            p.terminate()
        for ns in () if here else ("xcpa", "xcpg"):
            subprocess.run(["ip", "netns", "del", ns], capture_output=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
