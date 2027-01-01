"""
Check public gateways from outside, as an agent that GitHub Actions vouches for.

    python deploy/live_check.py https://directory.example gw1.example gw2.example

Only for a workflow with `id-token: write`. It changes nothing and sends no vendor a key.
"""
from __future__ import annotations

import json
import os
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

PURPOSE = {
    "statement": "Check every day that the public gateways let a proven agent in.",
    "beneficiaries": ["everyone who uses the public gateways"],
    "scopes": ["mcp:tools/notion-search"], "metrics": [],
    "background": {"organisation": "AGI Gateway", "jurisdiction": "IE",
                   "accountable": "Maintainers of AGI-Gateway/XCP",
                   "humanFallback": "A maintainer runs the same commands by hand.",
                   "laws": [{"cite": "GDPR Art. 5(1)(c)", "forbids": [],
                             "why": "The check needs no personal data, so it sends none."}]},
    "reviewAfterCalls": 10}


def ask(url: str, body=None, headers=None, tls=None) -> tuple[int, str]:
    req = urllib.request.Request(url, None if body is None else json.dumps(body).encode(), {
        "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
        "User-Agent": "xcp-live-check", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def check(gateway: str, where: Path) -> None:
    status, token = ask(f"{os.environ['ACTIONS_ID_TOKEN_REQUEST_URL']}&audience=https://{gateway}",
                        headers={"Authorization": "bearer " + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]})
    assert status == 200, f"GitHub gave no token ({status})"
    (where / "token").write_text(json.loads(token)["value"])
    (where / "purpose.json").write_text(json.dumps(PURPOSE))
    out = subprocess.run(["xcp", "join", f"https://{gateway}", "--dir", str(where), "--token-file",
                          str(where / "token"), "--purpose", str(where / "purpose.json")],
                         capture_output=True, text=True)
    said = out.stdout + out.stderr
    print(said)
    assert out.returncode == 0 and "in Hearth" in said, "not admitted to Hearth"
    tls = ssl.create_default_context()
    tls.load_cert_chain(where / "agent.pem", where / "agent.key")
    # Notion stands in Hearth. Without a key of ours Notion itself says no, which shows
    # that the gateway let the call through. Hell's answer would name the tier.
    status, text = ask(f"https://{gateway}/mcp/notion", {
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "notion-search", "arguments": {"query": "xcp"}}}, tls=tls)
    print(f"{gateway}: notion-search answered {status} {text[:400]}")
    assert "XCP standing" not in text and ("401" in text or "needs a key of your own" in text), \
        "the call did not reach Notion"


def main(directory: str, *gateways: str) -> None:
    failed = []
    status, text = ask(f"{directory}/v1/nodes")
    print(f"{directory}: {status} {text[:1500]}")
    failed += [f"{g} is not in the directory" for g in gateways if g not in text]
    for g in gateways:
        with tempfile.TemporaryDirectory() as d:
            try:
                check(g, Path(d))
            except Exception as e:                      # noqa: BLE001
                failed.append(f"{g}: {e}")
    sys.exit("\n".join(failed) or 0)


if __name__ == "__main__":
    main(*sys.argv[1:])
