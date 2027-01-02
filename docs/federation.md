---
title: The Safe Agentic Internet Federation
---

# The Safe Agentic Internet Federation

**An open federation of public gateways for agents. It opened on 1 January 2027 with three from
AGI Gateway: two in the United States and one in the European Union.** Anyone can run another
one and join. Nobody has to ask.

The list is at **[xcp.one](https://xcp.one/)**. It checks every gateway from outside, every two
minutes.

## Who is in it

<div id="xcp-federation" class="xcp-federation" aria-live="polite">
<p>The live list is at <a href="https://xcp.one/">xcp.one</a>. It starts with these gateways:</p>
<ul>
<li><code>eun1.xcp.one</code>, European Union (eu-north-1)</li>
<li><code>use1.xcp.one</code>, United States (us-east-1)</li>
<li><code>usw1.xcp.one</code>, United States (us-west-1)</li>
</ul>
</div>

Listed means one thing: the domain, its certificate and its signed identity belong together.
**It is not an endorsement.** Location and operator are what each gateway says about itself.

### The first day

On 1 January 2027 at 21:05 UTC the directory saw all three pass its checks. In the
[same run](https://github.com/AGI-Gateway/XCP/actions/runs/53199471599), an agent that no
operator had approved proved who it was with GitHub's identity service. Each gateway let it in
to [Hearth](purpose.md), the middle tier, for one day.

### What they reach

The three reach the MCP servers of sixteen vendors, from Airtable to Stripe. Our own agents check
each one every three minutes, through one gateway after another. **[xcp.one](https://xcp.one/#integrations)**
shows what they found and [what the words mean](directory.md#synthetic-checks). Most say "reachable,
sign-in not tested": the vendor answered, and we have no test account there.

Each caller signs in there with a key of its own, and the gateways keep none. Those companies
have no part in the federation. Heaven, the highest tier, is not set up on them yet.

## What the gateways do for each other

| | |
|---|---|
| **They check each other directly** | Each fetches the other's signed record and compares it with the live certificate. No central service is asked |
| **They keep checking** | A gateway that changes its identity or is revoked stops being a peer |
| **Each keeps its own rules** | A peer's agents can call nothing on your gateway until you allow it |
| **None depends on the list** | If xcp.one is down, nothing else notices. Anyone can run [another list](directory.md) |

## Use a gateway

Choose one that is live. If its operator has [opened the door](open-door.md), you need no
account:

```bash
pip install "agi-gateway-xcp[client]"
xcp join https://GATEWAY
```

**From Claude, ChatGPT, Copilot, Grok Bot and others:** [connect your agent](connect.md).

How far your agent gets depends on [what it proves](purpose.md). What the gateways keep about you
is in the [privacy notice](privacy-notice.md).

## Add yours

1. **Run a gateway** on a public address, with its own domain and a certificate.
   [On AWS](https://github.com/AGI-Gateway/XCP/blob/main/deploy/aws/README.md), or
   [anywhere else](agentic-internet.md). It needs `XCP_NODE_KEY` and `XCP_NODE_DOMAIN`.
2. **Name the gateways to peer with.** They find and verify each other at the start:

    ```bash
    XCP_SEED_PEERS=eun1.xcp.one,use1.xcp.one,usw1.xcp.one
    ```

3. **Put it on the list,** on [xcp.one](https://xcp.one/) or from a terminal:

    ```bash
    curl -X POST https://xcp.one/v1/nodes -H 'content-type: application/json' \
      -d '{"domain": "gateway.example.org"}'
    ```

It is checked at once and listed if it passes. A gateway that fails for seven days drops off,
and can join again.

Tell callers what you keep about them and how to reach you: put the address of your own notice in
`XCP_PRIVACY_NOTICE`.

## What "safe" means here, and what it doesn't

Every call is checked before it runs: who the agent is, whose authority it carries, what it may
reach, and what it may spend. That holds on each gateway for its own calls.

- **It doesn't make a gateway or an agent honest.** An identity is a name to hold someone to.
- **Limits and revocations are not shared.** Each gateway keeps its own. An agent that is barred
  from one has to be barred from the others too.
- **XCP has had no independent audit.** It is a draft proposal. The
  [review pack](review-pack.md) is where one can start.
- **No promise of uptime.** Each gateway is one server.
- **Each operator decides what it logs.** The three gateways above and xcp.one keep callers'
  addresses for 30 days. Their [privacy notice](privacy-notice.md) says what else they keep and
  how to object.

This page asks xcp.one for the list when you open it.
