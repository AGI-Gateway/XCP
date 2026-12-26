# A second implementation

The conformance suite exists to certify implementations other than the
reference. Until now nothing had ever run against it but the Python gateway,
which means the suite proved only that the reference agreed with itself.

This is an independent XCP gateway in TypeScript/Node, written against the
specification and the conformance clauses rather than by porting the Python. It
implements the `core` and `security` profiles.

```bash
npm ci --ignore-scripts --prefix ../../core/gateway-ts    # once
node server.mjs                       # listens on 8080
xcp conform http://127.0.0.1:8080 --profile core,security
```

## What it proved

Writing it surfaced spec ambiguities that a single implementation cannot reveal,
recorded in `FINDINGS.md`. That is the point of the exercise: a specification is
only as good as its second reader.

## What it is not

Not production software. No federation, no receipts, no settlement — those
profiles are unimplemented and the suite is told so rather than being given a
stub that appears to pass.

## Who it believes

Set these and it checks what the Python gateway checks:

| Setting | What it turns on |
|---|---|
| `XCP_MANDATE_SIGNERS` | A mandate counts only if one of these addresses signed it, for this agent. Unset, agents can write their own: development only. |
| `XCP_TLS_CERT`, `XCP_TLS_KEY`, `XCP_CLIENT_CA_BUNDLE` | The agent must hold the certificate it claims |
| `XCP_PURPOSES`, `XCP_PURPOSE_SIGNERS`, `XCP_REACH` | Hell and Hearth. Needs both of the above, or it won't start |

It never grants Heaven, which takes the judges' votes and a bound OAuth token. A target
placed in Heaven is refused here.

With `XCP_SHARED_STATE` set, several Node gateways share limits, sessions, revocations and
kills through Redis, as [the Python ones do](https://github.com/AGI-Gateway/XCP/blob/main/docs/brakes.md#run-several-gateways-as-one).
They share one allowance and one list of revoked agents with the Python gateways too, and
obey what your judges decide there. Sessions stay separate, and a kill made by a Node
gateway isn't seen by the Python ones. Without it, kills and revocations last until restart.

There's no policy, budget, approval or journal here. Use the Python gateway to protect
something that matters.
