# The open door: a gateway anyone may use

In production a gateway refuses agents whose certificate its operator's authority did not
sign. For a public gateway, set `XCP_OPEN_DOOR`. It then signs certificates itself, for a
day at a time, and the [three tiers](purpose.md) decide how far each caller gets.

| To stand in | An agent shows | Who approves it |
|---|---|---|
| **Hell** | Nothing | Nobody |
| **Hearth** | Who it is, and what its work is for | Its own organisation |
| **Heaven** | What [Heaven](heaven.md) asks of everyone | Every judge |

## Use one

```bash
pip install "agi-gateway-xcp[client]"
xcp join https://gateway.example
```

That makes a key, gets a certificate and says where both are. Any MCP client that can show
a certificate can then use `https://gateway.example/mcp`. Run it again the next day.

### Enter Hearth with a domain

```bash
xcp identity https://agents.acme.example > keys.json     # publish this where it says
xcp join https://gateway.example --domain https://agents.acme.example --purpose purpose.json
```

Your site is served over HTTPS, so a public certificate authority stands behind its name,
and the published key stands behind the request. The format is
[Web Bot Auth](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/), an
IETF draft. The gateway also wants `content-digest` signed, so that nobody can use the
signature for a key of their own.

A certificate from a public authority can't do this itself. They
[stopped signing them for clients](https://letsencrypt.org/2025/05/14/ending-tls-client-authentication/)
in 2026.

### Enter Hearth with a provider

```bash
xcp join https://gateway.example --token-file token.txt --purpose purpose.json
```

The token is an OpenID Connect token (a JWT) made for this gateway, from a provider it
lists. `/health` shows which, under `openDoor`. A workload in GitHub Actions or Google
Cloud can get one without a stored secret.

### The purpose

`python -m trust.purpose template` prints an example. Leave out `id`, `agents`, `notAfter`
and `signature`: the gateway sets them, and the proof of identity takes the signature's
place. A call outside its scopes stands in Hell. You need no `XCP-Purpose` header.

## Run one

`xcp gateway --domain gw.example.org --cert … --key … --open` sets all of this. By hand:

```bash
XCP_OPEN_DOOR=/var/lib/xcp/open        # its own authority is made and kept here
XCP_REACH=/etc/xcp/reach.json          # what stands in Hell. Unset, nothing does
XCP_NODE_URL=https://gateway.example   # proofs must name it
XCP_IDENTITY_PROVIDERS='{"https://token.actions.githubusercontent.com": ""}'
XCP_REGISTRAR=mtls XCP_TLS_CERT=… XCP_TLS_KEY=…
```

`XCP_CLIENT_CA_BUNDLE` and `XCP_MANDATE_SIGNERS` stay for agents of your own, and are not
needed otherwise. [On AWS](https://github.com/AGI-Gateway/XCP/blob/main/deploy/aws/README.md)
start from `examples/public-gateway`.

A public gateway learns things about strangers: their addresses at least, and who they are if they
prove it. Say what you keep and how to reach you, and put that page's address in
`XCP_PRIVACY_NOTICE`. `/health` shows it, and so does `xcp join`.
[Ours](privacy-notice.md) says what the three public gateways keep.

To shut the door to someone, name a domain, a provider or one account. A domain covers
everything under it, and the certificates already given out stop at once:

```bash
curl -X POST $GATEWAY/admin/door/bar -H "Authorization: Bearer $XCP_ADMIN_TOKEN" \
  -d '{"identity": "https://acme.example", "reason": "abuse"}'
```

`{"identity": …, "lift": true}` opens it again. Each gateway keeps its own list.

## Limits

- One address gets 10 certificates an hour, or 100 if its callers prove an identity. All
  the certificates used from one address share one allowance of calls.
- A caller in Hell is stopped by its first conflict. It can ask for another certificate.
- Needs TLS to end in the gateway, and one replica: `XCP_SHARED_STATE` doesn't carry it yet.
- The compiled gateway and the two Node gateways don't have it.

## What this does not prove

- **That anyone is honest.** A domain costs a few euros and a tenant at a provider is often
  free. A proven identity is a name to hold someone to.
- **That the purpose is true**, or that the organisation in it is the one that proved the
  domain. Tools are sent both: `identity` is what was proved, `organisation` what was said.
- **That a provider's token wasn't stolen.** Whoever holds one can use it first. It then
  works for one key only.
- That a domain still has its key. It is checked once a day, when the agent asks again.
