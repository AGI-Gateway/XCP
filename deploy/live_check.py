"""
Check public gateways from outside, as an agent that GitHub Actions vouches for.

    python deploy/live_check.py https://directory.example gw1.example gw2.example
    python deploy/live_check.py --connector https://directory.example

The first is only for a workflow with `id-token: write`. The second asks the directory's MCP
server what a marketplace's reviewer would. Neither changes anything or sends a vendor a key.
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


def connector(directory: str) -> None:
    """The MCP server of a directory, as marketplaces/listing.json describes it."""
    listing = json.loads((Path(__file__).parents[1] / "marketplaces/listing.json").read_text())

    def mcp(method: str, **params) -> dict:
        status, text = ask(f"{directory}/mcp", {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
                           {"MCP-Protocol-Version": "2025-11-25"})
        assert status == 200, f"{method} answered {status}. Does the directory run 0.6.0 or later?"
        return json.loads(text)["result"]
    hello = mcp("initialize", protocolVersion="2025-11-25", capabilities={},
                clientInfo={"name": "xcp-live-check", "version": "1"})
    print(f"{directory}/mcp: {hello['serverInfo']}")
    tools = {t["name"]: t for t in mcp("tools/list")["tools"]}
    assert set(tools) == set(listing["tools"]), f"it has {sorted(tools)}"
    for case in listing["positive"]:
        marks = tools[case["tool"]]["annotations"]
        assert marks["readOnlyHint"] is not marks["destructiveHint"], f"{case['tool']} has the labels of 0.6.0"
        got = mcp("tools/call", name=case["tool"], arguments=case["arguments"])
        said = got["content"][0]["text"]
        assert not got.get("isError") and said, f"{case['prompt']}: {said}"
        print(f"{case['tool']}: {said[:100]!r}")
    status, page = ask(directory, headers={"Accept": "text/html"})
    assert status == 200 and "Privacy notice" in page, "the page does not link to a privacy notice"


def main(directory: str, *gateways: str) -> None:
    if directory == "--connector":
        return connector(*gateways)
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
