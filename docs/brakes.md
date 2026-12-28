# The brakes

A mandate, a policy and a tier decide whether an agent **may** do something. The
brakes decide how often, how much in total, and whether a person has looked first.
They apply to tool calls, delegations, tool chains and calls relayed for a peer.

| Brake | What it does | Turned on by |
|---|---|---|
| **Approval** | Holds a call until a person signs that exact call. Good for one use, for 24 hours. | Policy, plus `XCP_APPROVERS` |
| **Budget** | Adds up what each agent spends in 24 hours | Policy, and the agent's tier |
| **Safe retry** | Runs a call once per `Idempotency-Key`; a repeat gets the first answer | The caller sends a key. `XCP_REQUIRE_RETRY_KEY=1` refuses calls without one |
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
call again. A different amount, target or agent needs its own approval. An approval names
the gateway it's for, so give every gateway its own `XCP_GATEWAY_ID`. Replicas that share
state are one gateway and use one ID.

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

## Run several gateways as one

Point every replica at one Redis:

```bash
XCP_SHARED_STATE='rediss://user:password@redis.internal:6379/0?ssl_ca_certs=/etc/xcp/tls/ca.crt'
XCP_GATEWAY_ID=xcp XCP_REPLICA_ID=$(hostname)
```

They then share retries, budgets, approvals, loop counts, each caller's rate and calls in
flight, sessions, revocations, and Hell, Hearth and Heaven. An `Idempotency-Key` runs once
whichever replica gets it, and an agent killed or revoked on one is stopped on all.

- **If Redis can't be reached, calls stop** with a 503. No replica counts alone.
- **Redis must not evict.** The gateway won't start unless `maxmemory-policy` is
  `noeviction`. Set `appendonly yes` too: what Redis loses, the gateways forget. With
  `appendfsync everysec` a crash can lose the last second, and so can failing over to a
  Redis replica.
- **It holds call arguments and tool answers.** Production requires `rediss://`. Give each
  group of gateways its own Redis.
- **Moving over:** leave `XCP_BRAKES_DB` and `XCP_STANDING_STATE` set for the first start.
  Revoked agents, kills and judgments are copied across. Budgets and approvals aren't.
- **Still separate:** the [journal](tracing.md) and alerts, one per replica, and
  `XCP_GLOBAL_RATE` and `XCP_GLOBAL_CONCURRENCY`, which protect one process.
- A slot held by a gateway that died comes back after five minutes.

Set it on the verifiers as well, or each has to be told about a revocation. The
[Node gateways](https://github.com/AGI-Gateway/XCP/tree/main/core/gateway-ts) read it too.

Copies of a [generated wrapper](connectors.md) share their calls in flight through it. Give
wrappers a Redis of their own, or a user that can only reach `{xcp-wrapper}:*`. Whoever can
write to the gateways' Redis can undo a revocation.

## What it doesn't do

- **It doesn't roll anything back.** `undo` records which action would; a person or
  an agent still has to call it.
- **It counts what the call says, not the bill.** Use `in <argument>` so the number is
  the one the tool uses.
- **Gateways share totals only through Redis.** Without `XCP_SHARED_STATE`, each replica
  allows the full budget. The Helm chart defaults to two replicas, and to one in
  [production mode](production.md).
- **It doesn't tell anyone a call is waiting.** Poll `/admin/approvals`.
- **Loop counts reset on restart**, and each worker keeps its own, unless they are shared.
