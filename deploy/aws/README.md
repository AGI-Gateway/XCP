# XCP on AWS

One server for each gateway, in any regions you like, and one for the public
[directory](../../directory/README.md). CloudFormation and the AWS CLI, nothing else.

```
 agent ──TLS, its own certificate──▶ use1.example.org  (us-east-1)  ◀──peers──▶ eun1.example.org
 browser ─────────────────────────▶ example.org        (directory)  ──checks each──▶ all of them
```

**There is no load balancer, on purpose.** The gateway has to see the agent's own
certificate. Anything that ends TLS in front of it hides that, and
[Heaven](../../docs/heaven.md) stays closed.

## Before you start

- A domain whose DNS you can change, and a default VPC in each region.
- An image digest of a release that has `ROLE=directory`.
- For agents of your own: `agents-ca.pem`, the certificate authority that vouches for them,
  and an address that may sign mandates (`XCP_MANDATE_SIGNERS`). Both private keys stay with
  you; `deploy.sh` refuses to upload one.
- For a gateway anyone may use, neither: start from `examples/public-gateway` and read
  [the open door](../../docs/open-door.md).

## Deploy

```bash
cp -r deploy/aws/examples/gateway my-gateway      # or public-gateway. Edit node.env
echo agreed > my-gateway/acme-terms               # you accept Let's Encrypt's terms
export AWS_PROFILE=...
deploy/aws/deploy.sh up gateway us-east-1 use1.example.org my-gateway ghcr.io/agi-gateway/xcp@sha256:…
```

It asks first, then prints the DNS record to add. The server waits for that record, gets
its certificate and starts. `deploy.sh status us-east-1 use1.example.org` shows when.

The directory is the same with `directory` in place of `gateway` and its own `node.env`. With a
file `give-names` beside it, each gateway that joins gets a [name](../../directory/README.md#names)
under the directory's domain. Add a wildcard record (`*`) to the same address for that.

**Then back up each node key, once, offline.** It is made on the server and kept in
Parameter Store as `/xcp/<domain>/node-key`. Losing it loses the node's identity for good.

## Change something

- **Settings, files or the image:** run `up` again, then `deploy.sh restart REGION DOMAIN`.
  Calls stop for a few seconds and agents open a new session.
- **The certificate** renews by itself, twice a day if due. The gateway restarts when it
  changes and publishes the [next binding](../../docs/agentic-internet.md), so peers keep trusting it.
- **The system:** `aws ssm start-session --target <server>`, then
  `sudo dnf upgrade --releasever=latest` and reboot. There is no SSH.

## Replace a server

An update that would replace the server fails, because the data volume can only be attached
to one. `deploy.sh` keeps the system image, network and zone as they were, so this only
happens if you change them yourself. Stop the server and detach the volume first.

## What is where

| | |
|---|---|
| `xcp-config-<account>-<region>` bucket | Your files. **Whoever can write here controls the server**: it runs `node.sh` from it as root |
| `/xcp/<domain>/` in Parameter Store | Node key and admin token, encrypted |
| The data volume | The open door's authority and its barred list, journal, spending totals, standing, bindings, certificate. Encrypted, copied daily, seven kept. Deleting the stack leaves a last snapshot |
| `/xcp/<domain>` in CloudWatch | What XCP prints, callers' addresses included, for 30 days |

## What it doesn't do

- **One server for each name.** If it fails, AWS restarts it; if its zone fails, it is down.
  The other gateways carry on, and agents have to choose to use them.
- **The gateways don't share budgets or revocations.** Each keeps its own. Revoke an agent
  on every one of them.
- **Anyone can peer, and that is not permission.** A peer is a node whose identity was
  checked. Its agents can call nothing here unless you turn on `XCP_TOOL_RELAY` or
  `XCP_A2A_ACCEPT`. For members only, use a [cluster](../../docs/agentic-internet.md).
- **IPv4 only.**
- No firewall service in front. XCP's own [limits](../../docs/brakes.md) are what stands
  between a server this size and a flood.
