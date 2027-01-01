# Agents that check the integrations

Seventeen small agents on [Amazon Bedrock AgentCore Runtime](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-get-started-code-deploy.html).
Each looks after one integration: it asks for one read-only tool through a public gateway, the
way any agent would, and tells the [directory](../../directory/README.md#synthetic-checks) how
it went and how long it took. The seventeenth checks the gateways themselves. They use no language model.

```
 schedule ──▶ agent ──its day's certificate──▶ gateway ──the vendor's key, if any──▶ vendor
                │
                └──signed report: which, when, why it failed, milliseconds──▶ directory
```

Sixteen vendors have one address for everybody. Databricks, Salesforce, Shopify, Snowflake and
Zendesk give each customer a different one, so a shared gateway can't offer them and no agent checks them.

## With and without a key

| | The agent | The directory shows |
|---|---|---|
| With a key | signs in and calls one tool that only reads | healthy, and the time that call took |
| Without | makes the same call, and hears the vendor ask for a key | reachable, sign-in not tested |

It is never shown as healthy without a key. `aws` needs none: it signs in with an AWS role of
its own that may do nothing but sign in.

## Deploy

You need the AWS CLI, Python 3.11 or later with pip, and gateways that list your directory's
integrations.

```bash
export AWS_PROFILE=...
./deploy.sh keys us-east-1 https://example.org > agents-keys.json
./deploy.sh up   us-east-1 https://example.org use1.example.org,eun1.example.org 900
```

The last number is the seconds between two checks of one integration, 180 at least. The agents
take the gateways in turn, so with three gateways each pair is checked every third time.

1. `keys` makes the key that all of them sign with, in Parameter Store, and prints its public half.
2. Put that file in the directory's config folder and set `XCP_DIRECTORY_CHECKERS=/config/agents-keys.json`
   and `XCP_DIRECTORY_URL`. The directory publishes it, so a gateway lets the agents into
   Hearth under the directory's domain. The gateways need no change.
3. `up` asks, then creates or updates everything. Until step 2 is live every check fails, and
   nothing is recorded.

`./deploy.sh status us-east-1` lists the schedules. `pause` stops them, and
`resume` or `up` starts them again. To remove everything, delete the stack `xcp-agents`, the bucket
`xcp-agents-…` and the parameters under `/xcp/agents`.

## Give one a key

Make a test account at the vendor, and the narrowest key that can read. Never use a person's own
account or a key with access to customers' data. Store it yourself, under the agent's name:

```bash
f=$(mktemp) && read -rs KEY && printf %s "$KEY" > "$f"; unset KEY      # mktemp: only you can read it
aws ssm put-parameter --region us-east-1 --type SecureString --name /xcp/agents/stripe --value "file://$f"
rm "$f"
```

The next check uses it. For a vendor that takes only OAuth, store JSON with `token_url`,
`client_id`, `refresh_token`, and `client_secret` if there is one. Add `"client_auth": "basic"`
if the vendor wants the secret in a header. The agent renews the token and keeps the new one.

**Use only keys made for you, or ones a vendor publishes for testing.** A key that turned up in
somebody's code is somebody's key.

## What it can't do

- **Write.** It calls only the tools in `probes.py`, and skips one that its vendor marks as writing.
- **See another agent's key.** Each has its own role. They share only the key they sign with.
- **Leak an answer.** Logs and reports hold a reason and a time, never what the vendor said.
- **Speak for the vendor.** One test account got one answer through one gateway.

## Cost

About $15 a month for 17 agents every 15 minutes, and about $75 every 3 minutes, which is as often
as they go. That is our estimate and not a bill: AgentCore charges for memory until a session has
been idle for a minute, so the cost follows the number of checks.
