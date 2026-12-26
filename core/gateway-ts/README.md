# Second gateway — Node

An independent XCP gateway written against `docs/protocol.md` and the
conformance clauses, **not** by porting the Python source.

```bash
XCP_UPSTREAMS='{"research":"https://your-mcp/mcp"}' node core/gateway-ts/gateway.mjs
xcp conform http://127.0.0.1:8080
```

## Why it exists

The conformance suite was built to certify independent implementations and had
never faced one. A suite that only ever runs against the implementation it was
written alongside is not a specification instrument — it is a regression test
with ambitions.

**Result: 15/15, conformant on core, stateless and security profiles.** The
specification is implementable from the document.

Dependency-free (`node:http` only), so it runs anywhere Node does and can be
audited in one sitting.

## What it implements

Session binding with seven-day expiry, identity parsing and verification,
mandate scope coverage including glob suffixes, expiry checks, version
negotiation (a caller that advertises nothing gets the **oldest** version),
lattice-keyed abuse controls with a bounded LRU, pre-auth metering, admin
authentication in constant time and **disabled when unset**, and body caps per
tier.

## What it does not

Federation, receipts, settlement, telemetry, policy, sealed credentials. Those
are reference-implementation features, and their absence is the point: a second
implementation should be free to implement a subset and still be conformant for
the profiles it claims.

## Who it believes

Set these and it checks what the Python gateway checks:

| Setting | What it turns on |
|---|---|
| `XCP_MANDATE_SIGNERS` | A mandate counts only if one of these addresses signed it, for this agent. Unset, agents can write their own: development only. |
| `XCP_TLS_CERT`, `XCP_TLS_KEY`, `XCP_CLIENT_CA_BUNDLE` | The agent must hold the certificate it claims |
| `XCP_PURPOSES`, `XCP_PURPOSE_SIGNERS`, `XCP_REACH` | Hell and Hearth. Needs both of the above, or it won't start |

It never grants Heaven, which takes the judges' votes and a bound OAuth token. A target
placed in Heaven is refused here.

The signature code is in `core/gateway-ts/trust.mjs`. It's tested against `eth_account`
but hasn't been reviewed by anyone outside the project, and kills last until restart. Use
the Python gateway to protect something that matters.
