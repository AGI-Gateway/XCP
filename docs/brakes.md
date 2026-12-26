# The brakes

A mandate, a policy and a tier decide whether an agent **may** do something. The
brakes decide how often, how much in total, and whether a person has looked first.
They apply to tool calls, delegations, tool chains and calls relayed for a peer.

| Brake | What it does | Turned on by |
|---|---|---|
| **Approval** | Holds a call until a person signs that exact call. Good for one use, for 24 hours. | Policy, plus `XCP_APPROVERS` |
| **Budget** | Adds up what each agent spends in 24 hours | Policy, and the agent's tier |
| **Safe retry** | Runs a call once per `Idempotency-Key`; a repeat gets the first answer | The caller sends a key |
| **Loop breaker** | Pauses an agent making the same call 20 times in a minute, or failing 10 times in a row on one tool | Always on |

Hitting a brake isn't a conflict. It never kills an agent or costs it Heaven.

## Write it in the policy

```
FinanceAgent MAY mcp:tools/invoice.pay up to 50000 USD in total_cents and 200000 per day [costly] undo mcp:tools/invoice.refund
FinanceAgent MUST mcp:tools/payroll.run [recoverable]
```

- **`in total_cents`** names the argument the tool really charges by. Without it, the
  call must state `amount_minor` and `currency`. A limited call that states no amount
  is refused.
- **`and 200000 per day`** is the running total, for each agent.
- **`undo`** names the action that takes this one back.
- **`MUST`** means allowed, once a person approves.

A person must approve every `[irreversible]` call, and every `[costly]` call with no
`undo`. Both also need a high tier: A2×H1 for costly, A2×H2 for irreversible.

Without a policy, an agent is still held to its tier's spending ceiling, counted per
currency over 24 hours. `xcp tier --table` lists them.

## Approve a call

The agent is told its call is waiting. An approver then runs:

```bash
curl -H "Authorization: Bearer $XCP_ADMIN_TOKEN" $GATEWAY/admin/approvals > waiting.json
XCP_APPROVER_KEY=0x… python -m trust.brakes sign waiting.json ap-1234 approve > answer.json
curl -X POST $GATEWAY/v1/approvals -d @answer.json
```

The command shows the call in full before signing it. The agent then makes the same
call again. A different amount, target or agent needs its own approval. Give every
gateway its own `XCP_GATEWAY_ID`, because an approval names the gateway it's for.

## When an answer is lost

A call that timed out may still have happened. It stays in the budget, and its key
won't run again: the agent gets a 409 telling it to check first. Only a call that
never connected, or that the tool turned away, is given back.

The key is passed to the tool, scoped to the agent, so a tool that supports
`Idempotency-Key` can also refuse a duplicate.

## See what happened

`GET /admin/brakes` shows today's spending by agent, and recent calls that were paid,
approved or have an undo.

## Settings

| Setting | |
|---|---|
| `XCP_BRAKES_DB` | File that remembers all this. Required in production with a policy. It holds call arguments and tool answers, so protect it. |
| `XCP_APPROVERS` | Addresses that may approve. Never an agent's own. |
| `XCP_LOOP_LIMIT` | `calls,seconds`. Default `20,60`. |

The same file remembers revoked agents, so `POST /admin/revoke` outlasts a restart. The
answer says `"permanent": true` when it does. There is no undo: to let that agent back
in, give it a new certificate.

## What it doesn't do

- **It doesn't roll anything back.** `undo` records which action would; a person or
  an agent still has to call it.
- **It counts what the call says, not the bill.** Use `in <argument>` so the number is
  the one the tool uses.
- **Gateways don't share totals.** Workers on one machine do. With two replicas an
  agent could spend its budget twice, so run one replica where budgets matter. The
  Helm chart defaults to two, and to one in [production mode](production.md).
- **It doesn't tell anyone a call is waiting.** Poll `/admin/approvals`.
- **Loop counts reset on restart**, and each worker keeps its own.
