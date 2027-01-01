---
title: Connect your agent
description: Add XCP to Claude, ChatGPT, GitHub Copilot, Grok Bot, Muse, Instinct and other agents.
---

# Connect your agent

There are two ways in, and they do different things.

| | What your agent gets | Where it works |
|---|---|---|
| [**The list**](#the-list-in-any-assistant) | Which gateways are working, how to use one, how to run one | Any assistant that takes an MCP server |
| [**A gateway's tools**](#a-gateways-tools-on-your-computer) | GitHub and other tools, with every call checked | Agents on your computer |

## The list, in any assistant

The address is **`https://xcp.one/mcp`**. It needs no account and no sign-in.

| In | Do this |
|---|---|
| **Claude** | [Add it](https://claude.ai/customize/connectors?modal=add-custom-connector&connectorName=XCP%20Gateways&connectorUrl=https%3A%2F%2Fxcp.one%2Fmcp), or Settings, Connectors, Add custom connector |
| **Claude Code** | `/plugin install xcp-gateways --marketplace AGI-Gateway/XCP` |
| **ChatGPT** | In developer mode, on the Plugins page, add a custom MCP server with that address and no authentication |
| **Codex** | `codex mcp add xcp --url https://xcp.one/mcp` |
| **GitHub Copilot CLI** | `copilot plugin marketplace add AGI-Gateway/XCP`, then `copilot plugin install xcp-gateways@xcp` |
| **VS Code** | `code --add-mcp '{"name":"xcp","type":"http","url":"https://xcp.one/mcp"}'` |
| **Grok Bot** | Ask it: "Add a custom MCP server called xcp at https://xcp.one/mcp", and approve the card |
| **Muse** | Ask it to connect to the MCP server at that address |
| **Instinct** | Ask it to connect to an MCP server, then send it that address. Instinct publishes no instructions for this, so it may not work for everyone |
| **Cursor** | Add `{"mcpServers": {"xcp": {"url": "https://xcp.one/mcp"}}}` to `~/.cursor/mcp.json` |
| **Google Antigravity** | `agy plugin install https://github.com/AGI-Gateway/XCP/tree/main/plugins/xcp-gateways` |
| **Gemini CLI** | `gemini extensions install https://github.com/AGI-Gateway/XCP` |

Then ask: *Which public XCP gateways offer GitHub tools, and are they working now?*

The plugins bring a short [skill](https://github.com/AGI-Gateway/XCP/blob/main/plugins/xcp-gateways/skills/use-xcp-gateways/SKILL.md)
as well, which tells the agent what a listing means and how to treat a refusal.

## A gateway's tools, on your computer

A gateway knows a caller by its certificate, and most agents can't show one. `xcp mcp` does it for
them. It joins the gateway, keeps the key on your computer, and joins again each day. It needs
Node.js 20 or later.

```json
{
  "mcpServers": {
    "xcp": {
      "command": "npx",
      "args": ["-y", "@agi-gateway/xcp", "mcp", "https://eun1.xcp.one", "--upstream", "github"],
      "env": {"XCP_UPSTREAM_CREDENTIAL": "your own GitHub token"}
    }
  }
}
```

That goes where your client keeps its MCP servers. In Claude Code:

```bash
claude mcp add xcp -e XCP_UPSTREAM_CREDENTIAL=… -- \
  npx -y @agi-gateway/xcp mcp https://eun1.xcp.one --upstream github
```

- **Your key passes through the gateway.** The gateway doesn't store it, but its operator could
  read it. Use a key with few rights, or [run your own gateway](self-serve.md).
- **You start in Hell,** where a gateway opens only some tools. On the three founding gateways
  that is GitHub's. For the others, [prove who you are](open-door.md#use-one) with `xcp join`.
  `xcp mcp` then uses that identity, and tells you when it lapses.
- **A refusal comes back in words,** so the agent can tell you why.

**Claude on the web, ChatGPT, Muse, Grok Bot and Instinct can't do this yet.** They run on
someone else's servers, and can't show a certificate of yours. They can use the list.

## What is kept about you

See the [privacy notice](privacy-notice.md) and the [terms of use](terms.md).
