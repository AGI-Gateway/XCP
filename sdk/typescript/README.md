# @agi-gateway/xcp

Call an [XCP](https://github.com/AGI-Gateway/XCP) gateway from JavaScript. XCP decides, call by
call, whether an AI agent may use a tool, and records what it did. No dependencies. Node 20 or
later.

```js
import { XCPClient } from "@agi-gateway/xcp";

const xcp = new XCPClient("https://gateway.example", {
  agentId: 42001,
  footprint: "0x…",          // Keccak-256 of the agent's certificate
});

await xcp.connect();
const answer = await xcp.callTool("orders", "invoice.read", { id: 77 }, { mandate });
await xcp.close();
```

`mandate` is the signed permission that somebody the gateway trusts gave this agent. Make one
with `python -m protocol.mandate sign`.

**Retries.** A tool call is sent again only if the gateway says it did not run. If `callTool`
throws with status 502, it may have run. To ask again safely, pass the same `idempotencyKey` both
times.

**Let an agent use a gateway.** For Claude Code, Cursor, VS Code and any other client that starts
MCP servers as local programs:

```json
{"mcpServers": {"xcp": {
  "command": "npx",
  "args": ["-y", "@agi-gateway/xcp", "mcp", "https://eun1.xcp.one", "--upstream", "github"],
  "env": {"XCP_UPSTREAM_CREDENTIAL": "your own GitHub token"}}}}
```

It joins the gateway by itself and keeps its key in `~/.xcp`. Your token passes through the
gateway, which does not store it. Use one with few rights.
[More](https://github.com/AGI-Gateway/XCP/blob/main/docs/connect.md)

**Run a gateway.** With Docker, a domain that points to the machine and its certificate:

```bash
npx @agi-gateway/xcp gateway --domain gw.example.org --cert fullchain.pem --key privkey.pem --open --list
```

It runs the signed container image of the same version. `--open` lets anyone in, to the lowest
tier. `--list` adds it to the public directory at [xcp.one](https://xcp.one). `--help` has the rest.

**Status.** XCP is a draft and has had no independent security audit.
[What it does not solve](https://github.com/AGI-Gateway/XCP/blob/main/docs/security.md)

MIT licence.
