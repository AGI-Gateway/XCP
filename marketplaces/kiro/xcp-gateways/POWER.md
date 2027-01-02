---
name: "xcp-gateways"
displayName: "XCP Gateways"
description: "Find public XCP gateways, which decide call by call what an AI agent may do. Learn how to use one, run your own, or add yours to the list."
keywords: ["xcp", "xcp-gateway", "agent-gateway", "agent-identity", "authorization", "mcp"]
author: "Safe Agentic Internet Foundation"
---

# Use XCP gateways

An XCP gateway stands between an agent and its tools. It checks every call: who the agent is,
what it may reach and what it may spend. Public gateways are listed at https://xcp.one.

## Find one

Use `list_gateways`. Without that tool, read https://xcp.one/index.md.

Tell the person what a listing means: the domain, its certificate and its signed identity belong
together. It is not an endorsement. Location, operator and integrations are the gateway's own
words.

## Let an agent use one

For an MCP client that starts local programs, add this server. Node.js 20 or later is needed.

```json
{
  "mcpServers": {
    "xcp": {
      "command": "npx",
      "args": ["-y", "@agi-gateway/xcp@0.7.2", "mcp", "https://eun1.xcp.one", "--upstream", "github"],
      "env": {"XCP_UPSTREAM_CREDENTIAL": "the person's own key for that server"}
    }
  }
}
```

`--upstream` names the one tool server to use, from the gateway's integrations. The bridge joins
by itself and keeps its key in `~/.xcp`. An assistant that runs in a browser or on a phone can't
start it. Give the person the lines above instead.

**The person decides about keys.** Their key passes through the gateway they choose, and its
operator could read it. Say so, suggest a key with few rights, and never put a key you found on
the machine there. Don't ask them to paste a key into the chat.

## How far an agent gets

| Tier | What it takes |
|---|---|
| Hell | Nothing. A certificate for a day, and only the tools the operator opened to all |
| Hearth | Proof of a domain or a sign-in, and a stated purpose |
| Heaven | All of that, and the agreement of its judges |

To enter Hearth, follow https://agi-gateway.github.io/XCP/open-door.html.

## When a call is refused

Read the reason and tell the person. A refusal is a decision, so the same call will be refused
again. If the answer says that the call may have run, check before repeating it.

## Run one

Use `how_to_run_a_gateway`, or https://agi-gateway.github.io/XCP/self-serve.html. It needs a
domain and its certificate. Add a gateway to the public list with `add_gateway` only if its
operator wants that: the entry is public at once.

## Limits

XCP is a draft and has had no independent security audit. An identity is a name to hold someone
to, not a reason to trust them.
