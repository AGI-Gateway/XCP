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

**Status.** XCP is a draft and has had no independent security audit.
[What it does not solve](https://github.com/AGI-Gateway/XCP/blob/main/docs/security.md)

MIT licence.
