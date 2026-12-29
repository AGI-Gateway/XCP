# Asking for a review

XCP decides whether an AI agent may make a call, and records what it did. It has had a lot
of testing by the people and tools that wrote it, and two AI models have read the source. No
person outside the project has reviewed it. We'd like that, and this page says what would help most.

## Where a mistake would matter most

In this order. A review of the first two alone would be worth having.

| Area | Code | The question |
|---|---|---|
| Who is asking | `core/gateway/tls.py`, `_on_wire` and `parse_ctx` in `core/gateway/xcp_gateway.py` | Can a caller be taken for an agent whose key it doesn't hold? |
| Who allowed it | `protocol/mandate.py`, `trust/standing.py`, `core/gateway-ts/trust.mjs` | Can an agent act without a permission someone trusted signed, or wider than it? |
| How often and how much | `trust/brakes.py`, `trust/shared.py` | Can two requests, or two gateways, both spend the last of a budget or both use one approval? |
| Heaven | `trust/oauth.py` | Is a token accepted that is stolen, stale or meant for someone else? |
| What happened | `telemetry/journal.py` | Can the record be changed without `verify` noticing? |
| Between nodes | `federation/delegation.py`, `security/xcpsec/egress.py` | Can a peer gain authority, or aim a node at something internal? |

We'd especially like a second opinion on three choices:

- **TLS is started by hand** on each connection, so that it can be counted before the
  handshake (`core/gateway/tls.py`).
- **QUIC in the compiled gateway** (`core/fastpath/quic.go`), about 130 lines around a large
  library. Can a call get in that TCP would have kept out?
- **Redis is trusted completely.** Whoever can write to it can undo a revocation.

## What you'd be working with

About 1,400 tests, every claim listed with its evidence in the [review pack](review-pack.md),
and our known gaps written down there. `make test` runs offline once dependencies are
installed. Please name the commit you reviewed.

## What we'd ask of you

- Findings with steps to reproduce them, sent through GitHub's private reporting
  (Security, then Report a vulnerability).
- Permission to publish the report once fixes ship, including what we chose not to fix.
- A second look at the fixes.

We'll answer within the times in
[SECURITY.md](https://github.com/AGI-Gateway/XCP/blob/main/SECURITY.md).

## A message you can send

> Hello,
>
> We maintain XCP, an open-source gateway that decides whether AI agents may use a tool and
> records what they did. Nobody outside the project has reviewed its security, and we want
> that done before more people rely on it.
>
> The most important part is small: how a caller proves who it is, and how a signed
> permission is checked. We've listed the questions we'd like answered, the tests behind each
> claim and the gaps we know about: https://github.com/AGI-Gateway/XCP/blob/main/docs/review-request.md
>
> Is this something you could take on? If so, could you tell us what scope you'd suggest, how
> long it would take and what it would cost? If it isn't a fit, we'd be grateful for a name.
