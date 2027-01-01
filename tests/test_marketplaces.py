"""
What the marketplaces get: the files agree with the listing, and the listing with the service.

    python tests/test_marketplaces.py
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import test_directory as D                                          # noqa: E402

service = D.service
LISTING = json.loads((ROOT / "marketplaces/listing.json").read_text())
PLUGIN = ROOT / "plugins/xcp-gateways"


def test_the_files_are_what_the_listing_says_and_within_the_limits(tmp_path):
    r = subprocess.run([sys.executable, str(ROOT / "scripts/build-connectors.py"), "--check", "--zip",
                        str(tmp_path / "p.zip")], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    with zipfile.ZipFile(tmp_path / "p.zip") as z:
        names = set(z.namelist())
        mcp = json.loads(z.read("xcp-gateways/mcp.json"))
    assert {n.split("/")[0] for n in names} == {"xcp-gateways"} and len(mcp["mcpServers"]) == 1
    # The portal refuses what belongs to other clients, and anything that runs by itself.
    assert not [n for n in names if "/." in n or "hooks" in n or "marketplace" in n]
    assert mcp["mcpServers"]["xcp"]["extensions"]["com.openai"]["auth"] == {"type": "none"}


def test_the_plugin_runs_nothing_and_goes_to_one_place():
    """Its README says so, and reviewers check."""
    for f in (".mcp.json", "mcp.json", "mcp_config.json"):
        servers = json.loads((PLUGIN / f).read_text())["mcpServers"]
        assert [s.get("url") or s.get("serverUrl") for s in servers.values()] == [LISTING["endpoint"]]
        assert "command" not in json.dumps(servers) and "headers" not in json.dumps(servers)
    assert not (PLUGIN / "hooks").exists() and not [p for p in PLUGIN.rglob("*") if p.is_symlink()]
    assert {p.suffix for p in PLUGIN.rglob("*") if p.is_file()} <= {".json", ".md", ".png", ".svg", ""}


def test_every_test_case_does_what_it_says(service, monkeypatch):
    c, b, w = service
    w.nodes["eun1.xcp.one"] = D.seen("e", upstreams=["github", "notion"], purposes=True)
    D.run(b.join("eun1.xcp.one"))
    b.entries["eun1.xcp.one"].state = "live"
    for case in LISTING["positive"]:
        r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                 "params": {"name": case["tool"], "arguments": case["arguments"]}})
        got = r.json()["result"]
        assert not got["isError"], (case["prompt"], got)
        assert "eun1.xcp.one" in got["content"][0]["text"] or case["tool"] == "how_to_run_a_gateway"
    assert "already listed" in got["content"][0]["text"], "a reviewer may repeat the last one"


def test_the_live_check_asks_what_a_reviewer_would(service, monkeypatch):
    from deploy import live_check as L
    import directory.app as A
    c, b, w = service
    w.nodes["eun1.xcp.one"] = D.seen("e", upstreams=["github", "notion"], purposes=True)
    D.run(b.join("eun1.xcp.one"))
    b.entries["eun1.xcp.one"].state = "live"

    def ask(url, body=None, headers=None, tls=None):
        r = c.request("GET" if body is None else "POST", url, json=body, headers=headers)
        return r.status_code, r.text
    monkeypatch.setattr(L, "ask", ask)
    with pytest.raises(AssertionError, match="privacy notice"):
        L.main("--connector", "https://dir.example")
    monkeypatch.setattr(A, "PRIVACY", LISTING["privacy"])
    L.main("--connector", "https://dir.example")


def test_a_marketplace_finds_its_token_and_nothing_else(service, monkeypatch):
    import directory.app as A
    c, _, _ = service
    assert c.get("/.well-known/openai-apps-challenge").status_code == 404
    monkeypatch.setattr(A, "PROOFS", A._proofs('{"openai-apps-challenge": "t-1", "api-catalog": "mine"}'))
    r = c.get("/.well-known/openai-apps-challenge")
    assert (r.status_code, r.text) == (200, "t-1") and r.headers["content-type"].startswith("text/plain")
    assert "linkset" in c.get("/.well-known/api-catalog").json(), "a proof takes no other file's place"
    for bad in ("[]", "{", '{"../x": "a"}', '{"a": ""}', '{"a": 1}', '{"A B": "x"}'):
        with pytest.raises(RuntimeError):
            A._proofs(bad)


def test_what_is_public_at_once_is_marked_so_that_a_person_is_asked():
    from directory.agents import TOOLS
    for t in TOOLS:
        marks = t["annotations"]
        assert marks["readOnlyHint"] is (t["name"] != "add_gateway") is not marks["destructiveHint"]


def test_the_registry_knows_the_package_is_ours():
    package = json.loads((ROOT / "sdk/typescript/package.json").read_text())
    entry = json.loads((ROOT / "marketplaces/registry/xcp.json").read_text())
    assert package["mcpName"] == entry["name"] and package["name"] == entry["packages"][0]["identifier"]
    assert package["version"] == entry["version"] == entry["packages"][0]["version"]


def test_the_pages_a_listing_points_to_exist():
    for key in ("documentation", "privacy", "terms"):
        name = LISTING[key].rsplit("/", 1)[1].removesuffix(".html")
        assert (ROOT / "docs" / f"{name}.md").is_file() and f"{name}.md" in (ROOT / "mkdocs.yml").read_text()
    for page in ("terms", "privacy-notice"):
        text = (ROOT / "docs" / f"{page}.md").read_text()
        assert LISTING["publisher"] in text and LISTING["email"] in text
    for name in re.findall(r"https://agi-gateway\.github\.io/XCP/([\w-]+)\.html",
                           (PLUGIN / "skills/use-xcp-gateways/SKILL.md").read_text()):
        assert (ROOT / "docs" / f"{name}.md").is_file(), name


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
