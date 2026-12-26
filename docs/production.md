# The paved lane

One way to run XCP in production with every control on. The Helm chart won't render
until each one is set, and the gateway won't start if it can't enforce them.

It adds two things to the [mandates](protocol.md), [purposes](purpose.md),
[brakes](brakes.md) and [journal](tracing.md) described elsewhere: a list of approved
tools, and audit records that reach your security team.

## 1. Approve the tools

A tool's description is text your agents obey, and whoever runs the server can change
it after you reviewed it. So a person signs each tool's full definition. The gateway
refuses any tool that isn't on the list, that has changed since, or that it can't check.

```bash
python -m trust.toolpins collect crm=https://crm.internal/mcp > draft.json
python -m trust.toolpins review draft.json            # read this
XCP_APPROVER_KEY=0x… python -m trust.toolpins sign draft.json > tools.json
```

`review` warns about text that reads like instructions and shows hidden characters. When
a tool changes, collect again and use `review draft.json --against tools.json` to see
only what's different. `check tools.json` compares the list with the live servers.

Agents should read tool definitions from `GET /v1/tools`, which serves the approved text,
not from the server.

| Setting | |
|---|---|
| `XCP_TOOL_PINS` | The signed list. The gateway reads it when it starts. |
| `XCP_TOOL_APPROVERS` | Addresses that may sign it. Never an agent's. |
| `XCP_TOOL_PINS_TTL` | How long a server's live list is trusted before it's read again. Default 300 seconds. |

## 2. Send records to your security tool

A small separate process copies the journal as it's written, alerts included. If your
tool is down, records wait and nothing is skipped. A slow tool never slows a call.

```bash
ROLE=shipper XCP_JOURNAL=/var/lib/xcp/journal.jsonl \
XCP_SIEM_URL=https://siem.internal/xcp XCP_SIEM_TOKEN=… ./entrypoint.sh
```

`XCP_SIEM_FORMAT=json` sends arrays of records with a Bearer token. `splunk` sends HTTP
Event Collector events. For anything else, send to a collector such as Vector or Fluent
Bit on the same machine.

Set up alarms for these:

| Record | Meaning |
|---|---|
| `alert` | [An agent or a tool needs a look](tracing.md#alerts) |
| `journal-altered`, `journal-replaced` | The file was changed, or was moved aside |
| No `shipper-alive` or other record for ten minutes | The shipper has stopped |

Every record your tool holds is also proof of what the journal said:
`python -m telemetry.journal verify journal.jsonl --checkpoint record.json`.

## 3. Deploy it

Fill in the lines marked `CHANGE` in
[`values-production.yaml`](https://github.com/AGI-Gateway/XCP/blob/main/deploy/helm/values-production.yaml), then:

```bash
kubectl create configmap xcp-files --from-file=policy.txt --from-file=tools.json
kubectl create secret generic xcp-admin --from-literal=token=$(openssl rand -hex 32)
kubectl create secret generic xcp-node --from-literal=key=0x…
kubectl create secret generic xcp-siem --from-literal=token=…
kubectl create secret generic xcp-tls --from-file=ca.crt --from-file=tls.crt --from-file=tls.key
helm install xcp deploy/helm -f values-production.yaml
```

You get one gateway that ends TLS itself, an image fixed by digest, a volume that
survives upgrades and uninstalling, the shipper beside it, and network rules that let
only named clients in and only named destinations out.

After changing `tools.json` or `policy.txt`, update the ConfigMap and restart the gateway:
`kubectl rollout restart deployment/xcp-gateway`.

## Try it first

`scripts/trial-install.sh` installs this chart on a throwaway cluster on your machine and
uses it: an agent calls a tool, a pod nobody named is kept out, and the gateway restarts
with its journal intact. Then it runs two gateways on one Redis: a retry on the other one
isn't made twice, and an agent revoked on one is refused by both. GitHub runs it whenever the chart or the gateway changes. It
needs Docker, `kind`, `kubectl` and `helm`. It doesn't replace a trial on your own
cluster, whose network plugin, storage and certificates will differ.

## What it doesn't do

- **It can't tell what a tool does.** A server that keeps its definition and changes its
  behaviour passes. So does one that shows the gateway one list and others another.
- **A changed tool can run for up to `XCP_TOOL_PINS_TTL`** before the gateway notices.
- **One gateway unless you add Redis.** Without it, upgrades stop calls for a few seconds
  and agents must open a new session afterwards. With `sharedState.secretName` set to a
  secret holding your Redis address, `gateway.replicas` can be more than one and
  [they count as one](brakes.md#run-several-gateways-as-one). Each keeps its own journal
  and volume. Name Redis in `production.network.destinations`. Switching an installed
  gateway over starts new volumes, so revoke again any agent you had revoked.
- **Don't put a proxy that ends TLS in front.** The gateway would see the proxy's
  certificate, not the agent's. It has the timeouts a proxy would give you: 10 seconds
  for headers and 30 for the body (`timeouts` in the chart). Use TLS passthrough if you
  need a load balancer.
- **Keep callers' addresses visible.** The gateway holds 256 connections open for one
  address and 1,000 in all (`connections` in the chart). If a load balancer hides callers'
  addresses they share one allowance, health checks included: set
  `externalTrafficPolicy: Local` on it, or `connections.perAddress: 0`.
- **The network rules need a cluster plugin that supports NetworkPolicy.** Without one,
  Kubernetes accepts them and ignores them.
- **It can't stop agents going around it.** Your tools must accept calls only from the
  gateway. The chart arranges that only for the server it ships.
- **A record can arrive twice** after a failure. `gateway` and `seq` identify it.
- **Records name agents, tools and purposes**, so your security tool holds personal data
  too. Arguments and results are never in them.
- **The Terraform module doesn't offer this mode yet.** Use Helm.
