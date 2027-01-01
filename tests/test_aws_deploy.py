"""
The AWS deployment, as far as it can be tested without AWS.

node.sh runs here against stand-ins for aws, docker and the disk tools.

    python tests/test_aws_deploy.py
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
AWS = ROOT / "deploy" / "aws"


class Cfn(yaml.SafeLoader):
    pass


Cfn.add_multi_constructor("!", lambda l, tag, n: {tag: (
    l.construct_scalar(n) if isinstance(n, yaml.ScalarNode) else
    l.construct_sequence(n, True) if isinstance(n, yaml.SequenceNode) else l.construct_mapping(n, True))})
T = yaml.load((AWS / "node.yaml").read_text(), Cfn)
R = T["Resources"]


def test_an_image_is_pinned_by_digest():
    ok = re.compile(T["Parameters"]["Image"]["AllowedPattern"])
    assert ok.match("ghcr.io/agi-gateway/xcp@sha256:" + "a" * 64)
    for bad in ("ghcr.io/agi-gateway/xcp:latest", "ghcr.io/agi-gateway/xcp", "x@sha256:12"):
        assert not ok.match(bad)
    assert re.match(T["Parameters"]["CertbotImage"]["AllowedPattern"],
                    T["Parameters"]["CertbotImage"]["Default"])


def test_only_the_two_web_ports_are_open_and_containers_cannot_reach_the_role():
    rules = R["Firewall"]["Properties"]["SecurityGroupIngress"]
    assert sorted(r["FromPort"] for r in rules) == [80, 443] == sorted(r["ToPort"] for r in rules)
    m = R["Server"]["Properties"]["MetadataOptions"]
    assert m["HttpTokens"] == "required" and m["HttpPutResponseHopLimit"] == 1
    assert "KeyName" not in R["Server"]["Properties"]


def test_a_node_reads_its_own_secrets_and_no_others():
    for s in R["NodeRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]:
        if any(a.startswith(("ssm:GetParameter", "s3:GetObject")) for a in
               ([s["Action"]] if isinstance(s["Action"], str) else s["Action"])):
            assert "${Domain}" in s["Resource"]["Sub"] or "${ConfigPrefix}" in s["Resource"]["Sub"]
    assert "ManagedPolicyArns" not in R["NodeRole"]["Properties"]


def test_the_data_outlives_the_stack_and_is_encrypted():
    assert R["Data"]["DeletionPolicy"] == R["Data"]["UpdateReplacePolicy"] == "Snapshot"
    assert R["Data"]["Properties"]["Encrypted"] is True


def test_aws_accepts_the_backup_policy_and_a_failed_create_can_be_retried():
    """AWS refuses a dot in these, and a log group left behind blocks the next attempt."""
    backup = T["Resources"]["Backup"]["Properties"]
    for text in (backup["Description"], backup["PolicyDetails"]["Schedules"][0]["Name"]):
        assert re.fullmatch(r"[0-9A-Za-z _-]+", text.replace("${Domain}", "use1.example.com"))
    assert T["Resources"]["Logs"]["DeletionPolicy"] == "RetainExceptOnCreate"


def test_the_examples_cannot_weaken_what_the_script_sets():
    sh = (AWS / "node.sh").read_text()
    run = sh[sh.index("local -a run="):]
    for fixed in ("XCP_PROFILE=production", "XCP_POSTURE=enforce", "XCP_SECURITY=1",
                  "XCP_RATE_LIMIT=1", "XCP_ALLOW_INSECURE_PEERS=0"):
        assert run.index("--env-file") < run.index(fixed)
    env = dict(line.split("=", 1) for line in
               (AWS / "examples/gateway/node.env").read_text().splitlines()
               if line and not line.startswith("#"))
    sys.path.insert(0, str(ROOT))
    from protocol.upstream_auth import from_env
    assert set(from_env(json.loads(env["XCP_UPSTREAMS"]), env)) == set(json.loads(env["XCP_UPSTREAMS"]))


FAKE = {
    "aws": '''case "$*" in
  *node-key*|*admin-token*) case $1$2 in
      ssmget-parameter) [ -n "${DENY:-}" ] && { echo AccessDenied >&2; exit 254; }
        n=$(echo "$*" | grep -o 'node-key\\|admin-token'); [ -f "$BOX/$n" ] && cat "$BOX/$n" || { echo ParameterNotFound >&2; exit 254; };; esac;;
  *put-parameter*) [ -n "${NOPUT:-}" ] && exit 254; s="$*"; f=${s##*file://}; n=$(grep -o 'node-key\\|admin-token' "$f"); [ -f "$BOX/$n" ] && exit 254
     sed 's/.*"Value":"\\([^"]*\\)".*/\\1/' "$f" > "$BOX/$n"; echo put >> "$BOX/did";;
  *certbot-image*|*image*) echo img;;
  *"s3 cp"*) mkdir -p "$BOX/run/config"; echo agreed > "$BOX/run/config/acme-terms"; : > "$BOX/run/config/node.env"
     [ -z "${FILES:-}" ] || cp "$FILES"/* "$BOX/run/config/";;
esac''',
    "docker": '''echo "docker $*" >> "$BOX/did"
case "$*" in *--entrypoint*) echo 0xnew;; *certonly*) [ -z "${REFUSE:-}" ] || exit 1
  n=$(echo "$*" | sed -n 's/.*--cert-name \\([^ ]*\\).*/\\1/p'); d="$BOX/data/letsencrypt/live/${n:-gw.example}"; mkdir -p "$d"
  for f in fullchain privkey; do echo one > "$d/$f.pem"; done;;
  *"certbot"*renew*|*" renew "*) [ -n "${NEW:-}" ] && echo two > "$BOX/data/letsencrypt/live/gw.example/fullchain.pem" || true;;
  *"--name xcp"*) echo "key=$XCP_NODE_KEY" >> "$BOX/did";; esac''',
    "mountpoint": '[ -f "$BOX/mounted" ]', "mount": 'touch "$BOX/mounted"',
    "lsblk": '''case "$*" in *NAME,TYPE*) printf '/dev/zram0 disk\\n/dev/nvme0n1 disk\\n/dev/nvme1n1 disk\\n';; *nvme0*) echo /;; esac''',
    "blkid": 'exit ${BLKID:-0}', "mkfs.xfs": 'echo "mkfs $*" >> "$BOX/did"', "sleep": ":",
    "curl": 'case "$*" in *public-ipv4*) echo 192.0.2.7;; *) echo t;; esac',
    "getent": 'echo "${DNS:-192.0.2.7} STREAM"', "systemctl": 'echo "systemctl $*" >> "$BOX/did"',
    "install": '''d=; a=(); while [ $# -gt 0 ]; do case $1 in -d) d=1;; -o|-g|-m) shift;; *) a+=("$1");; esac; shift; done
[ -n "$d" ] && mkdir -p "${a[@]}" || cp "${a[@]}"''',
}


@pytest.fixture
def server(tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "run").mkdir()
    for name, body in FAKE.items():
        f = tmp_path / "bin" / name
        f.write_text(f"#!/bin/bash\n{body}\n")
        f.chmod(0o755)
    (tmp_path / "conf").write_text("ROLE=gateway\nDOMAIN=gw.example\nREGION=eu-north-1\n"
                                   "CONFIG=s3://b/gw.example\nLOGS=/xcp/gw.example\n")
    sh = (AWS / "node.sh").read_text().replace("/etc/xcp.conf", str(tmp_path / "conf"))
    sh = sh.replace("DATA=/data", f"DATA={tmp_path}/data").replace("/run/xcp", f"{tmp_path}/run")
    (tmp_path / "node.sh").write_text(sh)

    def run(what="start", **env):
        (tmp_path / "did").write_text("")
        r = subprocess.run(["bash", str(tmp_path / "node.sh"), what], capture_output=True, text=True,
                           env={**os.environ, "BOX": str(tmp_path), **env,
                                "PATH": f"{tmp_path}/bin:{os.environ['PATH']}"}, timeout=30)
        return r, (tmp_path / "did").read_text()
    return run


def test_a_new_server_makes_one_identity_and_keeps_it(server):
    r, did = server(BLKID="2")
    assert r.returncode == 0, r.stderr
    assert did.count("mkfs") == 1 and "/dev/nvme1n1" in did
    assert did.count("put") == 2 and "key=0xnew" in did
    line = next(x for x in did.splitlines() if "--name xcp" in x)
    assert "0xnew" not in line, "the key is not on the command line"
    r, did = server()
    assert r.returncode == 0 and "put" not in did and "key=0xnew" in did
    assert "certonly" not in did, "it has a certificate already"


def test_a_key_that_cannot_be_read_is_not_replaced(server):
    r, did = server(DENY="1")
    assert r.returncode and "cannot read node-key" in r.stderr
    assert "put" not in did and "--name xcp" not in did


def test_a_key_that_cannot_be_kept_is_not_used(server):
    r, did = server(NOPUT="1")
    assert r.returncode and "--name xcp" not in did, "it would be lost at the next start"


def test_a_disk_that_cannot_be_read_is_not_formatted(server):
    r, did = server(BLKID="8")
    assert r.returncode and "mkfs" not in did


def test_no_certificate_is_asked_for_before_the_name_points_here(server):
    r, did = server(DNS="198.51.100.1")
    assert r.returncode and "waiting for gw.example" in r.stdout and "certonly" not in did


def test_only_a_changed_certificate_restarts_the_gateway(server):
    server()
    r, did = server("renew")
    assert r.returncode == 0 and "systemctl" not in did, r.stderr
    r, did = server("renew", NEW="1")
    assert r.returncode == 0 and "restart --no-block xcp.service" in did, r.stderr


def test_a_name_gets_a_certificate_while_the_directory_gives_it(server, tmp_path):
    server()
    names, out = tmp_path / "data/xcp/nodes.json.names", tmp_path / "data/tls/names"
    names.write_text("gw-acme-example\n../../etc\nA;b\n")
    r, did = server("names")
    assert r.returncode == 0 and did.count("certonly") == 1, r.stderr
    assert "-d gw-acme-example.gw.example" in did
    assert (out / "gw-acme-example/cert.pem").read_text() == "one\n"
    assert "certonly" not in server("names")[1]
    names.write_text("b-example\n")
    r, did = server("names", DNS="192.0.2.99")
    assert r.returncode == 0 and "certonly" not in did, "its name does not point here"
    assert "delete --non-interactive --cert-name gw-acme-example.gw.example" in did
    assert not (out / "gw-acme-example").exists()
    # A refusal is not asked about again today, and a flood of names gets a few.
    names.write_text("".join(f"n{i}-example\n" for i in range(9)))
    assert server("names", REFUSE="1")[1].count("certonly") == 4
    assert "certonly" not in server("names", REFUSE="1")[1]


def test_the_public_gateway_really_starts_with_what_the_script_gives_it(server, tmp_path):
    """The script's settings and the example's, given to the gateway itself."""
    import shlex
    import ssl
    import urllib.request
    sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
    import test_directory as D
    import test_oauth as T
    example, config = AWS / "examples/public-gateway", tmp_path / "run" / "config"
    r, did = server(FILES=str(example))
    assert r.returncode == 0, r.stderr
    words = shlex.split(next(x for x in did.splitlines() if "--name xcp" in x))
    env = dict(line.split("=", 1) for line in (example / "node.env").read_text().splitlines()
               if line and not line.startswith("#"))
    env.update(w.split("=", 1) for a, w in zip(words, words[1:]) if a == "-e" and "=" in w)
    (tmp_path / "state").mkdir()
    T.write(tmp_path, "cert", T.cert("localhost"))
    port = D.free()
    env = {k: v.replace("/var/lib/xcp", str(tmp_path / "state")).replace("/config/", f"{config}/")
           for k, v in env.items()}
    env.update(XCP_TLS_CERT=str(tmp_path / "cert.pem"), XCP_TLS_KEY=str(tmp_path / "cert.key"),
               PORT=str(port), HOST="127.0.0.1", XCP_NODE_KEY=D.KEYS[0], XCP_ADMIN_TOKEN="t",
               XCP_SEED_PEERS="", PYTHONPATH=str(ROOT),
               PATH=f"{Path(sys.executable).parent}:{os.environ['PATH']}")
    log = tmp_path / "log"
    p = subprocess.Popen(["sh", str(ROOT / "entrypoint.sh")], cwd=ROOT, env=env,
                         stdout=log.open("w"), stderr=subprocess.STDOUT)
    try:
        ctx = ssl.create_default_context(cafile=str(tmp_path / "cert.pem"))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                             urllib.request.HTTPSHandler(context=ctx))

        def health():
            assert p.poll() is None, log.read_text()[-2000:]
            try:
                return json.load(opener.open(f"https://localhost:{port}/health", timeout=3))
            except OSError:
                return None
        D.eventually(health, "it did not start", 15)
        h = health()
        assert h["posture"] == "enforce" and h["registrar"]["kind"] == "mtls"
        assert h["openDoor"]["hell"] == "anyone" and len(h["openDoor"]["hearth"]) == 5
    finally:
        p.terminate()
        p.wait(20)


def test_a_private_key_or_a_secret_is_not_uploaded(tmp_path):
    def up():
        return subprocess.run(["bash", str(AWS / "deploy.sh"), "up", "directory", "us-east-1", "d.example",
                               str(tmp_path), "i"], capture_output=True, text=True,
                              env={**os.environ, "PATH": "/usr/bin:/bin"}, stdin=subprocess.DEVNULL)
    (tmp_path / "node.env").write_text("XCP_ADMIN_TOKEN=x\n")
    assert "not secrets" in up().stderr
    (tmp_path / "node.env").write_text("A=1\n")
    (tmp_path / "ca.key").write_text("-----BEGIN EC " + "PRIVATE KEY-----\n")
    assert "must not leave" in up().stderr


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
