# XCP Gateways

Find public [XCP](https://github.com/AGI-Gateway/XCP) gateways, learn how to use one, run your
own, or add yours to the list. An XCP gateway stands between AI agents and the tools they use,
and decides call by call what an agent may do.

![The XCP Gateways icon: a gateway with three steps in it](assets/icon.png)

## Install

| In | |
|---|---|
| Claude Code | `/plugin install xcp-gateways --marketplace AGI-Gateway/XCP` |
| GitHub Copilot CLI | `copilot plugin marketplace add AGI-Gateway/XCP`, then `copilot plugin install xcp-gateways@xcp` |
| Anything that takes the address of an MCP server | `https://xcp.one/mcp`, with no sign-in |

[Claude, ChatGPT, Grok Bot, Muse, Instinct and others](https://agi-gateway.github.io/XCP/connect.html)

## What is in it

- **A connector** to `https://xcp.one/mcp`, the public list of gateways. No account and no
  sign-in. It has four tools: `list_gateways`, `how_to_use_a_gateway`, `how_to_run_a_gateway`
  and `add_gateway`.
- **A skill**, `use-xcp-gateways`, which explains the three tiers, what a listing means and how
  to treat a refusal.

Nothing in this plugin runs on your computer. It has no hooks and no local server.

## What it sends, and where

Only what the assistant passes to those four tools goes to xcp.one. That service keeps your
internet address in its logs for 30 days. `add_gateway` makes the domain you give it public, so
your client should ask you first. The [privacy notice](https://agi-gateway.github.io/XCP/privacy-notice.html)
has the rest.

The skill also explains a separate program that lets an agent use a gateway's tools with your own
key. You start that yourself. Your key then passes through the gateway you choose.

## Status

XCP is an open-source draft. It has had no independent security audit, and a listing is not an
endorsement of a gateway.

Questions and problems: [GitHub issues](https://github.com/AGI-Gateway/XCP/issues) or
xcp@agi-gateway.org. MIT licence.
