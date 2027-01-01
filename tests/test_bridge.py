"""
`npx @agi-gateway/xcp mcp` — an agent that only speaks MCP over stdio, at a real gateway.

    python tests/test_bridge.py
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from cryptography import x509                                       # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization as ser  # noqa: E402

import test_door as T                                               # noqa: E402
from trust.door import Door, prepare                                        # noqa: E402

pki, gateway = T.pki, T.gateway


@pytest.fixture
def another(pki, tmp_path_factory):
    """One whose allowance for this address nobody has used yet."""
    yield from T.open_gateway(pki, tmp_path_factory.mktemp("gw"))


pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="needs Node.js")

HELLO = {"method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                            "clientInfo": {"name": "t", "version": "1"}}}
MODERN = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
          "io.modelcontextprotocol/clientCapabilities": {}}


def say(text="x", **params):
    return {"method": "tools/call", "params": {"name": "say", "arguments": {"text": text}, **params}}


def run(gateway, home, *messages, at="", args=(), **env):
    """What a client reads back, by id, and what was said on stderr."""
    lines = [m if isinstance(m, str) else json.dumps({"jsonrpc": "2.0", "id": i, **m})
             for i, m in enumerate(messages)]
    r = subprocess.run(
        ["node", str(ROOT / "sdk/typescript/bin/xcp.mjs"), "mcp",
         at or f"https://localhost:{gateway.port}", *args],
        input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=60,
        env={"PATH": os.environ["PATH"], "HOME": str(home),
             "NODE_EXTRA_CA_CERTS": str(gateway.pki / "ca.pem"), **env})
    return {d["id"]: d for d in map(json.loads, r.stdout.splitlines())}, r


def text(d):
    return d["result"]["content"][0]["text"]


def test_it_joins_and_calls_a_tool_and_is_told_no_in_words(gateway, tmp_path):
    got, r = run(gateway, tmp_path, HELLO,
                 json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                 say(), args=("--upstream", "low"))
    assert got[0]["result"]["protocolVersion"] == "2025-11-25", r.stderr
    assert "hello" in json.dumps(got[2]) and set(got) == {0, 2}, "a notification has no answer"
    assert "in Hell" in r.stderr and "https://gateway.example/privacy" in r.stderr
    where = tmp_path / ".xcp" / f"localhost_{gateway.port}"
    assert os.stat(where / "agent.key").st_mode & 0o777 == 0o600
    c = x509.load_pem_x509_certificate((where / "agent.pem").read_bytes())
    assert c.subject.rfc4514_string().startswith("CN=open-")

    got, r = run(gateway, tmp_path, HELLO, say(), args=("--upstream=mid",))
    assert got[1]["result"]["isError"] and "hearth" in text(got[1]).lower()
    assert "joined" not in r.stderr, "the certificate from before is used again"


def test_the_new_revision_of_mcp_goes_through_with_its_headers(gateway, tmp_path):
    got, r = run(gateway, tmp_path, {"method": "server/discover", "params": {"_meta": MODERN}},
                 say(_meta=MODERN), args=("--upstream", "low"))
    assert "2026-07-28" in got[0]["result"]["supportedVersions"], r.stderr
    assert "hello" in json.dumps(got[1]), got


def test_your_key_goes_to_the_server_you_name_and_not_without_one(gateway, tmp_path):
    got, _ = run(gateway, tmp_path, HELLO, say(), args=("--upstream", "low"), XCP_UPSTREAM_CREDENTIAL="k-1")
    assert "hello" in json.dumps(got[1])
    seen = {k.lower(): v for k, v in T.Tools.seen.items()}
    assert seen["xcp-upstream-credential"] == "k-1"
    got, r = run(gateway, tmp_path, HELLO, XCP_UPSTREAM_CREDENTIAL="k-1")
    assert r.returncode == 1 and "--upstream" in r.stderr and not got
    got, r = run(gateway, tmp_path, HELLO, args=("--upstream", "low"), XCP_UPSTREAM_CREDENTIAL="a\r\nX: b")
    assert r.returncode == 1 and "k-1" not in r.stderr


def test_what_it_cannot_do_it_says(gateway, tmp_path):
    got, r = run(gateway, tmp_path, "nonsense", "null", say(), args=("--upstream", "nothere"))
    assert got[None]["error"]["code"] in (-32700, -32600)
    assert "no such tool server" in text(got[2])
    got, r = run(gateway, tmp_path, HELLO, say(), at=f"https://localhost:{T.D.free()}")
    assert "could not be reached" in got[0]["error"]["message"]
    assert "could not be reached" in text(got[1]) and "may have run" not in text(got[1])
    for bad in ("http://localhost", "https://a:b@localhost"):
        assert run(gateway, tmp_path, HELLO, at=bad)[1].returncode == 1


def test_it_joins_again_when_it_has_to_and_never_in_place_of_a_proven_identity(another, tmp_path):
    where = tmp_path / ".xcp" / f"localhost_{another.port}"
    call = lambda: run(another, tmp_path, say(), args=("--upstream", "low"))     # noqa: E731
    call()
    key = ser.load_pem_private_key((where / "agent.key").read_bytes(), None)
    ask = (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([]))
           .sign(key, hashes.SHA256()).public_bytes(ser.Encoding.PEM).decode())
    yesterday = Door(str(another.dir / "door"), clock=lambda: time.time() - 90_000)
    (where / "agent.pem").write_text(yesterday.issue(ask, "a")["certificate"])
    got, r = call()
    assert "joined" in r.stderr and "hello" in json.dumps(got[0]), got

    # From an authority this gateway no longer has: the connection itself is refused.
    prepare(str(tmp_path / "old"))
    (where / "agent.pem").write_text(Door(str(tmp_path / "old")).issue(ask, "a")["certificate"])
    got, r = call()
    assert "joined" in r.stderr and "hello" in json.dumps(got[0]), got

    (where / "agent.pem").write_text(
        yesterday.issue(ask, "a", "https://agents.acme.example")["certificate"])
    got, r = call()
    assert "joined" not in r.stderr and "xcp join" in text(got[0]) and "lapsed" in text(got[0])


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
