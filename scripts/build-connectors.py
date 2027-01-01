#!/usr/bin/env python3
"""
build-connectors.py — one description of the connector, in every marketplace's format.

    python scripts/build-connectors.py                 write the files
    python scripts/build-connectors.py --check         fail if a file is not what it would write
    python scripts/build-connectors.py --zip out.zip   the package OpenAI's portal takes

marketplaces/listing.json is the source, with the version from pyproject.toml. The skill, the
README and the icon in plugins/xcp-gateways are written by hand; only the version and the gateway
in the skill's example are kept in step.

The limits checked here are the marketplaces' own, as read on 1 January 2027. See
marketplaces/README.md for where each file goes.
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = Path("plugins/xcp-gateways")
SKILL = PLUGIN / "skills/use-xcp-gateways/SKILL.md"
AGENT_PLUGINS = "https://agent-plugins.org/schemas/1.0.0/"
REGISTRY = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
OWNER = "io.github.AGI-Gateway"


def version() -> str:
    return re.search(r'^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(), re.M)[1]


def problems(d: dict[str, Any]) -> list[str]:
    """What a marketplace would send back."""
    from directory.agents import TOOLS
    out = []

    def most(what: str, text: str, n: int) -> None:
        if len(text) > n:
            out.append(f"{what} has {len(text)} characters, and {n} is the most")
    most("displayName", d["displayName"], 30)
    most("tagline", d["tagline"], 30)
    most("short", d["short"], 100)
    most("long", d["long"], 4000)
    if not 120 <= len(d["description"]) <= 160:
        out.append(f"description has {len(d['description'])} characters; 120 to 160 are wanted")
    if re.search(r"\b(plugin|mcp|claude|gemini|cursor|antigravity|official)\b", d["displayName"], re.I):
        out.append("displayName has a word that a marketplace refuses")
    if len(d["prompts"]) != 3:
        out.append("three prompts are wanted")
    for p in d["prompts"]:
        most("a prompt", p, 128)
    if len(d["positive"]) != 5 or len(d["negative"]) != 3:
        out.append("five positive and three negative test cases are wanted")
    for key in ("website", "documentation", "support", "privacy", "terms", "icon", "endpoint"):
        if not d[key].startswith("https://"):
            out.append(f"{key} must be an https address")
    have = {t["name"]: t for t in TOOLS}
    if set(have) != set(d["tools"]):
        out.append(f"the tools are {sorted(have)}, and {sorted(d['tools'])} are explained")
    for case in d["positive"]:
        tool = have.get(case["tool"])
        if tool is None or set(case["arguments"]) - set(tool["inputSchema"]["properties"]):
            out.append(f"a test case calls {case['tool']} in a way it has not got")
    for name, tool in have.items():
        marks = tool["annotations"]
        if not tool.get("title") or len(name) > 64 or not all(
                isinstance(marks.get(h), bool) for h in ("readOnlyHint", "destructiveHint", "openWorldHint")):
            out.append(f"{name} needs a title and all three hints")
    icon = (ROOT / PLUGIN / "assets/icon.png").read_bytes()
    size = struct.unpack(">II", icon[16:24])
    if size != (512, 512):
        out.append(f"icon.png is {size}, and 512 by 512 is wanted")
    readme = re.sub(r"```.*?```", "", (ROOT / PLUGIN / "README.md").read_text(), flags=re.S)
    if len(readme.split()) < 40:
        out.append("the plugin's README is too short")
    return out


def files(d: dict[str, Any], v: str) -> dict[str, Any]:
    """{path: content}. A dict or a list is JSON, and text is itself."""
    who = {"name": d["publisher"], "email": d["email"], "url": d["website"]}
    about = {"homepage": d["documentation"], "repository": d["repository"], "license": d["license"],
             "keywords": d["keywords"]}
    face = {"name": d["name"], "displayName": d["displayName"], "version": v, "description": d["description"]}
    http = {"mcpServers": {"xcp": {"type": "http", "url": d["endpoint"]}}}
    here = f"./{PLUGIN}"
    entry = {"name": d["name"], "source": here, "description": d["description"]}
    shop = {"name": "xcp", "owner": {"name": d["publisher"], "email": d["email"]}}
    source = {"url": d["repository"], "source": "github"}
    served = {"$schema": REGISTRY, "version": v, "websiteUrl": d["documentation"],
              "icons": [{"src": d["icon"], "mimeType": "image/png", "sizes": ["512x512"]}]}
    out: dict[str, Any] = {
        # ChatGPT, Codex, GitHub Copilot and VS Code: Agent Plugins 1.0
        PLUGIN / "plugin.json": {
            "$schema": AGENT_PLUGINS + "plugin.schema.json", "name": d["name"], "version": v,
            "description": d["description"], "author": who, **about,
            "extensions": {"com.openai": {"interface": {
                "displayName": d["displayName"], "shortDescription": d["tagline"],
                "longDescription": d["long"], "developerName": d["publisher"],
                "category": "Developer Tools", "capabilities": [t.replace("_", " ").capitalize() for t in d["tools"]],
                "websiteURL": d["website"], "supportURL": d["support"],
                "privacyPolicyURL": d["privacy"], "termsOfServiceURL": d["terms"],
                "defaultPrompt": d["prompts"], "brandColor": d["color"],
                "composerIcon": "./assets/icon.png", "logo": "./assets/icon.png"}}}},
        PLUGIN / "mcp.json": {
            "$schema": AGENT_PLUGINS + "mcp.schema.json",
            "mcpServers": {"xcp": {"type": "streamable-http", "url": d["endpoint"]}}},
        # Claude, and Grok Build, which reads the same files
        PLUGIN / ".claude-plugin/plugin.json": {**face, "author": who, **about, "privacyPolicyUrl": d["privacy"]},
        PLUGIN / ".mcp.json": http,
        # Cursor and Grok Bot
        PLUGIN / ".cursor-plugin/plugin.json": {
            **face, "author": {k: who[k] for k in ("name", "email")}, "publisher": d["publisher"], **about,
            "logo": "assets/icon.png", "category": "security", "skills": "./skills/", "mcpServers": "./.mcp.json"},
        # Google Antigravity
        PLUGIN / ".antigravity-plugin/plugin.json": {
            "$schema": "https://antigravity.google/schemas/v1/plugin.json", **face,
            "logo": "./assets/icon.png", "suggestedPrompts": d["prompts"], "author": who, **about},
        PLUGIN / "mcp_config.json": {"mcpServers": {"xcp": {"serverUrl": d["endpoint"]}}},
        # This repository as a marketplace of its own, for each client that reads one
        ".claude-plugin/marketplace.json": {
            "$schema": "https://anthropic.com/claude-code/marketplace.schema.json", **shop,
            "description": d["short"], "plugins": [entry]},
        ".cursor-plugin/marketplace.json": {
            **shop, "metadata": {"description": d["short"]}, "plugins": [entry]},
        ".github/plugin/marketplace.json": {
            **shop, "metadata": {"description": d["short"], "version": v}, "plugins": [{**entry, "version": v}]},
        ".agents/plugins/marketplace.json": {
            "name": "xcp", "interface": {"displayName": "XCP"}, "plugins": [{
                "name": d["name"], "source": {"source": "local", "path": here},
                "policy": {"installation": "AVAILABLE", "authentication": "ON_USE"},
                "category": "Developer Tools"}]},
        "gemini-extension.json": {
            "name": d["name"], "version": v, "description": d["description"],
            "mcpServers": {"xcp": {"httpUrl": d["endpoint"]}}},
        # The MCP Registry, which most directories copy from
        "marketplaces/registry/xcp-directory.json": {
            **served, "name": f"{OWNER}/xcp-directory", "title": d["displayName"], "description": d["short"],
            "repository": {**source, "subfolder": "directory"},
            "remotes": [{"type": "streamable-http", "url": d["endpoint"]}]},
        "marketplaces/registry/xcp.json": {
            **served, "name": f"{OWNER}/xcp", "title": "XCP Gateway Bridge",
            "description": "Let an agent use the tools behind an XCP gateway, which checks every call.",
            "repository": {**source, "subfolder": "sdk/typescript"},
            "packages": [{
                "registryType": "npm", "registryBaseUrl": "https://registry.npmjs.org",
                "identifier": "@agi-gateway/xcp", "version": v, "runtimeHint": "npx",
                "transport": {"type": "stdio"},
                "packageArguments": [
                    {"type": "positional", "value": "mcp"},
                    {"type": "positional", "valueHint": "gateway", "isRequired": True, "default": d["gateway"],
                     "description": "The gateway to use. Public ones are listed at https://xcp.one"},
                    {"type": "named", "name": "--upstream", "valueHint": "server",
                     "description": "Use only this tool server, such as github. Needed with a key"}],
                "environmentVariables": [{
                    "name": "XCP_UPSTREAM_CREDENTIAL", "isSecret": True, "isRequired": False,
                    "description": "Your own key for that server. It passes through the gateway"}]}]},
        # Docker's catalog: the folder goes into servers/ there
        "marketplaces/docker/xcp-gateways/server.yaml": _yaml(d),
        "marketplaces/docker/xcp-gateways/tools.json": [],
        "marketplaces/docker/xcp-gateways/readme.md": f"Docs: {d['documentation']}\n",
        # Kiro
        "marketplaces/kiro/xcp-gateways/mcp.json": {"mcpServers": {"xcp": {"url": d["endpoint"]}}},
        "marketplaces/kiro/xcp-gateways/POWER.md": _power(d, v),
        # One entry for the list in xai-org/plugin-marketplace. The commit goes in by hand.
        "marketplaces/grok-build.json": {
            "name": d["name"], "description": d["short"], "category": "security",
            "source": {"source": "url", "url": d["repository"] + ".git", "sha": "THE COMMIT OF THE RELEASE",
                       "path": str(PLUGIN)},
            "homepage": d["documentation"], "keywords": ["xcp", "xcp gateway", "xcp.one"], "domains": ["xcp.one"],
            "author": {"name": d["publisher"], "url": d["website"]}},
        "marketplaces/answers.md": _answers(d, v),
        SKILL: _skill(d, v),
    }
    return {str(k): c for k, c in out.items()}


def _skill(d: dict[str, Any], v: str) -> str:
    text = (ROOT / SKILL).read_text(encoding="utf-8")
    text = re.sub(r"@agi-gateway/xcp@[^\"]+\"", f'@agi-gateway/xcp@{v}"', text)
    return re.sub(r'("mcp", )"[^"]+"', rf'\1"{d["gateway"]}"', text)


def _power(d: dict[str, Any], v: str) -> str:
    body = _skill(d, v).split("---\n", 2)[2]
    return (f'---\nname: "{d["name"]}"\ndisplayName: "{d["displayName"]}"\ndescription: "{d["description"]}"\n'
            f'keywords: {json.dumps(d["keywords"])}\nauthor: "{d["publisher"]}"\n---\n{body}')


def _yaml(d: dict[str, Any]) -> str:
    return f"""name: {d['name']}
type: remote
dynamic:
  tools: true
meta:
  category: security
  tags:
    - security
    - agent-gateway
    - remote
about:
  title: {d['displayName']}
  description: {json.dumps(d['description'])}
  icon: {d['icon']}
remote:
  transport_type: streamable-http
  url: {d['endpoint']}
"""


def _answers(d: dict[str, Any], v: str) -> str:
    from directory.agents import TOOLS
    yes = {True: "yes", False: "no"}
    rows = "\n".join(f"| {k} | {x} |" for k, x in (
        ("Name", d["displayName"]), ("Identifier", f"`{d['name']}`"), ("Version", v),
        ("Tagline (30)", d["tagline"]), ("Short description (100)", d["short"]),
        ("Description (160)", d["description"]), ("Category", "Developer tools, or security"),
        ("Publisher", d["publisher"]), ("MCP server", f"`{d['endpoint']}`, streamable HTTP"),
        ("Sign-in", "None"), ("Website", d["website"]), ("Documentation", d["documentation"]),
        ("Support", f"{d['support']}, {d['email']}"), ("Privacy", d["privacy"]), ("Terms", d["terms"]),
        ("Source", f"{d['repository']}, folder `{PLUGIN}`"), ("Licence", d["license"]),
        ("Icon", f"`{PLUGIN}/assets/icon.png`, 512 by 512"), ("Keywords", ", ".join(d["keywords"]))))
    tools = "\n\n".join(
        f"### `{t['name']}`\n\n| Label | Value | Why |\n|---|---|---|\n" + "\n".join(
            f"| {hint} | {yes[t['annotations'][hint]]} | {d['tools'][t['name']][key]} |"
            for hint, key in (("readOnlyHint", "readOnly"), ("openWorldHint", "openWorld"),
                              ("destructiveHint", "destructive"))) for t in TOOLS)
    good = "\n".join(f"{i}. **{c['prompt']}**\n   Tool: `{c['tool']}` with `{json.dumps(c['arguments'])}`\n"
                     f"   Expected: {c['expected']}" for i, c in enumerate(d["positive"], 1))
    bad = "\n".join(f"{i}. **{c['prompt']}**\n   No tool should run. {c['why']}"
                    for i, c in enumerate(d["negative"], 1))
    prompts = "\n".join(f"- {p}" for p in d["prompts"])
    return f"""<!-- Written by scripts/build-connectors.py from listing.json. Change that instead. -->

# What to answer in a submission form

{rows.join(('| Field | Answer |' + chr(10) + '|---|---|' + chr(10), ''))}

**Long description**

{d['long']}

**Example prompts**

{prompts}

## Tools, and why each has its labels

{tools}

## Test cases

They need no account. Every one can be repeated without changing anything.

**It should help**

{good}

**It should stay out of the way**

{bad}

## Data

- **What it receives:** the arguments of those four tools. It gets no files, no conversation and
  no account details.
- **What it keeps:** the caller's internet address and the path, for 30 days, in logs. A domain
  given to `add_gateway` becomes public.
- **Who else gets it:** Amazon Web Services, which runs the server. Nobody else.
- **Money:** none is taken, moved or shown.
- **Accounts:** there are none, so a reviewer needs no test account.
"""


def zip_for_openai(made: dict[str, Any], to: Path) -> None:
    """One plugin folder with portable files only, and the sign-in setting the portal wants."""
    mcp = json.loads(json.dumps(made[str(PLUGIN / "mcp.json")]))
    mcp["mcpServers"]["xcp"]["extensions"] = {"com.openai": {"auth": {"type": "none"}}}
    with zipfile.ZipFile(to, "w", zipfile.ZIP_DEFLATED) as z:
        def put(name: Path, data: bytes) -> None:
            z.writestr(zipfile.ZipInfo(f"{PLUGIN.name}/{name}", (2027, 1, 1, 0, 0, 0)), data)
        put(Path("plugin.json"), _text(made[str(PLUGIN / "plugin.json")]).encode())
        put(Path("mcp.json"), _text(mcp).encode())
        put(Path("skills/use-xcp-gateways/SKILL.md"), made[str(SKILL)].encode())
        for name in ("README.md", "LICENSE", "assets/icon.png"):
            put(Path(name), (ROOT / PLUGIN / name).read_bytes())


def _text(content: Any) -> str:
    return content if isinstance(content, str) else json.dumps(content, indent=2, ensure_ascii=False) + "\n"


def main() -> int:
    a = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    a.add_argument("--check", action="store_true")
    a.add_argument("--zip", type=Path)
    args = a.parse_args()
    sys.path.insert(0, str(ROOT))
    d = json.loads((ROOT / "marketplaces/listing.json").read_text(encoding="utf-8"))
    wrong = problems(d)
    made = files(d, version())
    for name, content in made.items():
        at, text = ROOT / name, _text(content)
        if at.is_file() and at.read_text(encoding="utf-8") == text:
            continue
        if args.check:
            wrong.append(f"{name} is not what scripts/build-connectors.py writes")
        else:
            at.parent.mkdir(parents=True, exist_ok=True)
            at.write_text(text, encoding="utf-8")
    for w in wrong:
        print(w, file=sys.stderr)
    if args.zip and not wrong:
        zip_for_openai(made, args.zip)
    print(f"{len(made)} files for {d['name']} {version()}")
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
