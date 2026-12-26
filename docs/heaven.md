# Entra and OAuth: the way into Heaven

The judges' vote says a workflow **deserves** Heaven. It doesn't show that the
caller **is** that workflow. An access token bound to the caller's certificate does.

On every call, Heaven needs all of these:

| Proof | Who vouches |
|---|---|
| The agent's certificate is on this TLS connection, and matches its footprint | Your CA |
| An access token bound to that certificate, for this gateway | Your identity provider |
| The `XCP.Heaven` role in that token | Your identity administrator |
| A mandate for this agent, signed by a trusted delegator | Whoever you list in `XCP_MANDATE_SIGNERS` |
| A signed purpose that covers the call | A trusted person |
| A unanimous vote | The judges |

Leave out the token or the role and the call stands in Hearth. Send a token that is
expired, stolen or not bound, and the call is refused with 401.

## Before you start with Entra

**Certificate-bound Entra tokens are in private preview** (as of December 2026).
Microsoft calls them
[mTLS proof-of-possession tokens](https://learn.microsoft.com/en-us/entra/msidweb/call-downstream-apis/token-binding),
and your tenant may need to be enrolled. An ordinary Entra bearer token is refused,
because anyone who copies it can use it.

Any other OAuth server works if it issues JWT access tokens bound to a certificate
under [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705).

## Set up the identity provider

In Entra:

1. Register an app for the gateway. Its application id is the audience.
2. Add an app role with the value `XCP.Heaven`, for applications.
3. Register each agent as an app with its own certificate, and assign it the role.
4. Have the agent request an mTLS proof-of-possession token through a Microsoft
   authentication library (MSAL) that supports it.

The certificate must also be signed by a CA your gateway trusts for agents.

## Set up the gateway

```bash
# TLS must end at the gateway, so it can see each agent's certificate
XCP_TLS_CERT=/etc/xcp/server.pem
XCP_TLS_KEY=/etc/xcp/server.key
XCP_CLIENT_CA_BUNDLE=/etc/xcp/agents-ca.pem

# Who may sign mandates. Never an agent's own address
XCP_MANDATE_SIGNERS=0x…

# Entra
XCP_ENTRA_TENANT=<tenant id>
XCP_OAUTH_AUDIENCE=<the gateway's application id>

# or any RFC 8705 issuer
XCP_OIDC_ISSUER=https://id.example.com
XCP_OAUTH_JWKS=https://id.example.com/keys
XCP_OAUTH_AUDIENCE=xcp-gateway
```

Start it with `entrypoint.sh` or the container image. If a proxy sits in front, use
**TLS passthrough**. A proxy that ends TLS hides the agent's certificate, and Heaven
stays closed.

With `XCP_REGISTRAR=oidc`, the same token also opens sessions in production. A
signed-in person's Entra token raises the human tier to H2. An app-only token leaves
it at H0, and the Entra preview issues only app-only tokens so far.

## Check it against the real thing

```bash
python -m trust.oauth check                                      # your settings
python -m trust.oauth check --token-file token.txt --cert agent.pem   # and a token
```

The first asks your identity provider for its issuer and keys and compares them with what
this gateway expects. The second judges a real token exactly as the gateway would, and says
which check fails. It never prints the token.

## Call it

```bash
curl https://gateway.example/v1/a2t/call \
  --cert agent.pem --key agent.key \
  -H "Authorization: Bearer $TOKEN" \
  -H "XCP-Agent-Identity: 0;0;$FOOTPRINT" \
  -H "XCP-Mandate: $MANDATE" \
  -H "XCP-Purpose: invoice-triage" \
  -d '{"server": "ledger", "tool": "pay", "arguments": {}}'
```

Entra's own scheme, `Authorization: mtls_pop …`, is accepted too. The token stops at
the gateway and is never passed to the tool.

`/.well-known/oauth-protected-resource` tells clients which issuer to use.

## What it doesn't do

- **No bound token from a live Entra tenant has been tried.** A weekly job compares the
  issuer and keys with Microsoft's live service. The tokens in the tests are built to
  Entra's documented format. If you have the preview, please run the check above.
- **It doesn't check revocation at the issuer.** A revoked token works until it
  expires, and tokens lasting longer than a day are refused. To stop a workflow at
  once, suspend its purpose or revoke its session.
- **It covers agents calling XCP**, not XCP calling a tool with a bound token.
- **Calls relayed from another gateway** stand in Hearth at most, because the
  agent's certificate isn't on that connection.
- **A new certificate is a new fingerprint**, so renewing one needs a new purpose
  record and a new vote.
