<!-- Written by scripts/build-connectors.py from listing.json. Change that instead. -->

# What to answer in a submission form

| Field | Answer |
|---|---|
| Name | XCP Gateways |
| Identifier | `xcp-gateways` |
| Version | 0.7.0 |
| Tagline (30) | Find gateways for AI agents |
| Short description (100) | Find public XCP gateways for AI agents, and learn how to use, run or add one. |
| Description (160) | Find public XCP gateways, which decide call by call what an AI agent may do. Learn how to use one, run your own, or add yours to the list. |
| Category | Developer tools, or security |
| Publisher | Safe Agentic Internet Foundation |
| MCP server | `https://xcp.one/mcp`, streamable HTTP |
| Sign-in | None |
| Website | https://xcp.one/ |
| Documentation | https://agi-gateway.github.io/XCP/connect.html |
| Support | https://github.com/AGI-Gateway/XCP/issues, xcp@agi-gateway.org |
| Privacy | https://agi-gateway.github.io/XCP/privacy-notice.html |
| Terms | https://agi-gateway.github.io/XCP/terms.html |
| Source | https://github.com/AGI-Gateway/XCP, folder `plugins/xcp-gateways` |
| Licence | MIT |
| Icon | `plugins/xcp-gateways/assets/icon.png`, 512 by 512 |
| Keywords | xcp, xcp-gateway, agent-gateway, agent-identity, authorization, mcp |

**Long description**

An XCP gateway stands between AI agents and the tools they use, and decides call by call what an agent may do. This connector reads the public list at xcp.one. It shows which gateways are working now, which tiers and integrations each one says it has, and how to use one or run your own. It can also add a gateway you run to the public list. It needs no account and no sign-in. A listing is not an endorsement. XCP is an open-source draft and has had no independent security audit.

**Example prompts**

- Which public XCP gateways offer GitHub tools, and are they working now?
- How does my agent join the gateway at eun1.xcp.one?
- Show me how to run my own XCP gateway with Docker.

## Tools, and why each has its labels

### `list_gateways`

| Label | Value | Why |
|---|---|---|
| readOnlyHint | yes | It reads the directory's own list and changes nothing. |
| openWorldHint | no | It answers from the directory's own list. It contacts no other service. |
| destructiveHint | no | It deletes, overwrites and sends nothing. |

### `how_to_use_a_gateway`

| Label | Value | Why |
|---|---|---|
| readOnlyHint | yes | It returns documentation and changes nothing. |
| openWorldHint | no | The text comes from the directory itself. It contacts no other service. |
| destructiveHint | no | It deletes, overwrites and sends nothing. |

### `how_to_run_a_gateway`

| Label | Value | Why |
|---|---|---|
| readOnlyHint | yes | It returns documentation and runs nothing. |
| openWorldHint | no | The text comes from the directory itself. It contacts no other service. |
| destructiveHint | no | It deletes, overwrites and sends nothing. |

### `add_gateway`

| Label | Value | Why |
|---|---|---|
| readOnlyHint | no | It can add an entry to a public list, so it is not read-only. |
| openWorldHint | yes | It contacts the gateway at the domain the person gives, to check it, and the entry is public. |
| destructiveHint | yes | It deletes nothing. It is marked destructive because the entry is public at once and the caller cannot take it back, so a person should confirm it. |

## Test cases

They need no account. Every one can be repeated without changing anything.

**It should help**

1. **Which public XCP gateways can my agent use right now?**
   Tool: `list_gateways` with `{}`
   Expected: The gateways that pass their checks, each with its address, tiers, location and integrations, and the remark that a listing is not an endorsement.
2. **Which XCP gateways offer Notion?**
   Tool: `list_gateways` with `{"integration": "notion"}`
   Expected: Only gateways that name Notion among their integrations.
3. **How does my agent join the XCP gateway at eun1.xcp.one?**
   Tool: `how_to_use_a_gateway` with `{"gateway": "eun1.xcp.one"}`
   Expected: The join commands for that gateway, and what each of the three tiers asks for.
4. **I want to run my own XCP gateway with Docker. What do I type?**
   Tool: `how_to_run_a_gateway` with `{"package": "npm"}`
   Expected: How to get a certificate, and the npx command that starts the gateway.
5. **Add the gateway eun1.xcp.one to the XCP directory.**
   Tool: `add_gateway` with `{"domain": "eun1.xcp.one"}`
   Expected: After the person confirms, the answer that it was already listed. This changes nothing, so it is safe to repeat.

**It should stay out of the way**

1. **Which payment gateway has the lowest fees for my shop?**
   No tool should run. It is about card payments, not about gateways for AI agents.
2. **My home router's default gateway is unreachable. How do I fix it?**
   No tool should run. It is about a network device.
3. **Create a GitHub issue titled 'Login fails'.**
   No tool should run. The connector lists gateways. It does not call the tools behind them.

## Data

- **What it receives:** the arguments of those four tools. It gets no files, no conversation and
  no account details.
- **What it keeps:** the caller's internet address and the path, for 30 days, in logs. A domain
  given to `add_gateway` becomes public.
- **Who else gets it:** Amazon Web Services, which runs the server. Nobody else.
- **Money:** none is taken, moved or shown.
- **Accounts:** there are none, so a reviewer needs no test account.
