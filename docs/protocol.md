# XCP Protocol Reference

This document specifies the wire-level contract of the reference implementation:
the headers, the session and mandate flow, and the scope grammar. It follows
`draft-xcp-trust-envelope`; where the draft and this code differ, the code is
the source of truth for this repository.

> XCP and the ERC-8004x Session Registry are draft proposals. Field names and
> shapes may change before a released spec.

## Transport

The canonical transport is gRPC over one mTLS (TLS 1.3) connection, with three
bidirectional streams multiplexed as HTTP/2 streams — defined in
[`proto/xcp_streams.proto`](https://github.com/AGI-Gateway/XCP/blob/main/proto/xcp_streams.proto). For ease of testing and
integration, the reference gateway also exposes the same operations over
HTTP/JSON, which is what the four clients and the examples use. The semantics are
identical; only the framing differs. The compiled gateway also takes it over
[QUIC, as HTTP/3](https://github.com/AGI-Gateway/XCP/blob/main/quic.md).

A governed call must never be sent in early data (0-RTT), over TLS or over QUIC: whoever
recorded it could send it again.

## Headers

Two headers carry the XCP envelope on every governed request.

### `XCP-Agent-Identity`

```
XCP-Agent-Identity: <agentId>;<chainId>;<footprint>
```

- `agentId` — decimal ERC-8004 Identity Registry token id
- `chainId` — decimal chain id of the settlement chain (e.g. `8453` for Base)
- `footprint` — `0x`-prefixed `keccak256(DER(cert))` of the session certificate

The gateway recomputes/verifies the footprint against the live connection and the
Session Registry. The header is an assertion; verification is what makes it true.

### `XCP-Mandate`

A JSON object (compact) proving authorization for the specific action:

```json
{
  "mandateId": "m-tools",
  "delegator": "0xSPONSOR…",
  "agent": "0xFOOTPRINT…",
  "mandateScope": ["mcp:tools/research.*"],
  "notAfter": 1767225600,
  "leaf": "0x…",
  "proof": ["0x…", "0x…"],
  "signature": "0x…"
}
```

- `delegator` — who grants the authority; must be the address that signed
- `agent` — footprint of the certificate it was given to; useless to anyone else
- `mandateScope` — the granted scopes (see grammar below)
- `notAfter` — unix seconds; at most 90 days away
- `leaf` — keccak of the canonical mandate fields; recomputed, never trusted
- `proof` — Merkle inclusion path to the session's `mandateRoot`
- `signature` — the delegator's EIP-712 signature over all of the above except
  `leaf` and `proof`. Classical: `0x` and 65 bytes of secp256k1. Hybrid: `mldsa65:` and,
  as unpadded base64url, those 65 bytes, the ML-DSA-65 public key (1952) and an ML-DSA-65
  signature (3309, context `XCP`) of the same bytes the classical one hashes. Both must
  hold. The `delegator` is then `0x<address>+mldsa65:0x<Keccak-256 of the public key>`.
  See [post-quantum cryptography](https://github.com/AGI-Gateway/XCP/blob/main/post-quantum.md)

A mandate counts only if its delegator is trusted: listed in
`XCP_MANDATE_SIGNERS`, or committed to in the session's on-chain mandate root.
The gateway checks this itself when `XCP_MANDATE_SIGNERS` is set, and asks the
verifier when `XCP_VERIFY_URL` is set. The production profile needs at least one
of them. With neither, in development, agents can write their own mandates and the
gateway warns about it at startup.

```bash
XCP_MANDATE_KEY=0x… python -m protocol.mandate sign \
  --agent 0xFOOTPRINT --scope 'mcp:tools/research.*' --hours 8
```

A mandate can't be withdrawn before it expires, so keep it short. To stop an agent
at once, revoke its session.

The two Node reference gateways don't check signatures yet. Use them to study the
protocol, not to protect anything.

### `XCP-Verified-By` (gateway → upstream)

When the gateway forwards a verified call upstream, it strips any client-supplied
trust markers and sets:

```
XCP-Agent-Identity: <verified identity>
XCP-Verified-By: <gateway id>
```

Upstream servers trust the identity only when `XCP-Verified-By` is present, so an
agent cannot forge a "verified" identity by setting the header itself.

## Session lifecycle

```
POST /v1/session/open
  → { agentId, chainId, footprint }
  ← { sessionId, mandateRoot, rails, notAfter }
```

The gateway records the footprint binding. With an external verifier the binding
must already exist on-chain (created by the agent's controller calling
`setBinding` on the Session Registry); the gateway reads it. In local mode the
gateway's in-memory registry records it directly.

```
POST /v1/session/close        → ends the caller's own session
POST /admin/revoke            → kill switch (local registry); on-chain uses revokeSession
```

Closing takes effect at the next call, which gets a 401 until the agent opens a session
again. A caller with no session to close also gets a 401. Gateways that share state close it
together; others have to be told one by one. With an external verifier the binding stays in
the registry: the gateway stops honouring it, and forgets that on a restart unless it has
shared state.

Closing is not revoking. The agent still holds its certificate and may open another session,
and `/mcp` opens one by itself when the certificate or `XCP-Agent-Identity` is shown. To keep
an agent out, revoke it. The compiled gateway has no sessions, so nothing to close.

A binding's `notAfter` is capped at 7 days from issuance. Revocation is intended
to terminate live connections within about one block on-chain.

## Action requests

All three take the two XCP headers plus a small JSON body.

### A2T — Agent → Tool

```
POST /v1/a2t/call
  { "server": "research", "tool": "fetch", "arguments": { … } }
```

Scope required: `mcp:tools/<tool>`. On success the gateway forwards a JSON-RPC
`tools/call` to the upstream MCP server named by `server` (resolved through
`XCP_UPSTREAMS`) and returns its result.

### Standard MCP

```
POST /mcp              the only tool server, or all of them with names like server__tool
POST /mcp/{server}     one tool server, under its own tool names
```

For any MCP client: 2026-07-28 and the revisions that begin with `initialize`. It needs
two fixed headers, `XCP-Agent-Identity` and `XCP-Mandate`, and only the mandate where TLS
ends at the gateway, because the certificate says who is calling. There is no separate
session to open. Every check is the same as for `/v1/a2t/call`.

- A refused call is a tool result with `isError`, so that the model reads why. The
  details are in `_meta["xcp/refusal"]`. An unknown caller gets HTTP 401.
- To make a retry safe, put a key in the call's `_meta["xcp/idempotency-key"]`.
- `tools/list` shows approved tools if you use tool pins, and only those the mandate
  covers.
- A web page may use it only from an origin named in `XCP_MCP_ORIGINS`.

Not offered: resources, prompts, notifications, batches, and requests from a tool server
back to the agent. The Node gateway does not have this endpoint yet.

Tool servers may speak any revision too. The gateway asks each one once an hour, with
requests that do nothing, and keeps a separate session for each agent where one is needed.

### A2A — Agent ↔ Agent

```
POST /v1/a2a/delegate
  { "peerDid": "did:8004:8453:0x…", "task": { … } }
```

Scope required: `a2a:delegate/<peerDid>`. **Both** the caller's and the peer's
sessions must be verified before a delegation is bridged — neither side extends
implicit trust.

With a `destination`, the gateway signs a ticket for that node and delivers it. A ticket works
**once**. The answer's `state` is the furthest step there is evidence for:

| `state` | Means | Evidence |
|---|---|---|
| `authorized` | This gateway allowed it. It has not been handed over | Its journal |
| `delivered` | The destination answered, but did not sign what it decided. `evidenceMissing` says why | None |
| `accepted`, `refused` | The destination took it on, or did not | `statement`, signed by the destination |
| `unknown` | The answer was lost. It may have arrived | None |

A tool call relayed through another node comes back with `XCP-Delegation-Statement`: *executed*,
*failed*, *unknown* or *refused*, with a digest of the exact answer. The gateway passes it on only
if the signature is the other node's. It is base64url JSON with `ticket`, `state`, `tier`,
`result`, `by`, `at` and `signature`, where the signature is over
`XCP-Delegation-Statement-v1:` and the digest of the other fields as sorted JSON.

### T2T — Tool ↔ Tool

```
POST /v1/t2t/pipe
  { "src": "research.fetch", "dst": "summarize.run", "payload": { … } }
```

Scope required: `t2t:chain/<src>-><dst>`. The mandate is carried on the hop, so
the chain is authorized without a round-trip back through the agent, and each hop
is independently attributable.

## Scope grammar

Scopes are colon/slash-delimited strings. A granted scope **covers** a requested
scope by exact match or a single trailing-wildcard prefix:

```
granted  mcp:tools/research.*     covers   mcp:tools/research.fetch      ✓
granted  mcp:tools/research.*     covers   mcp:tools/research.summarize  ✓
granted  mcp:tools/research.*     covers   mcp:tools/payments.transfer   ✗
granted  a2a:delegate/did:8004:…  covers   a2a:delegate/did:8004:…       ✓ (exact)
granted  pay:x402/*               covers   pay:x402/transfer             ✓
```

Namespaces in use:

| Namespace | Example | Guards |
|-----------|---------|--------|
| `mcp:tools/` | `mcp:tools/research.fetch` | A2T tool calls |
| `a2a:delegate/` | `a2a:delegate/<peerDid>` | A2A delegations |
| `t2t:chain/` | `t2t:chain/<src>-><dst>` | T2T chains |
| `pay:<rail>/` | `pay:x402/transfer` | settlement (double-gated with railsBitmap) |

## Rails bitmap

The session binding carries a bitmap of allowed payment rails:

```
bit 0  x402
bit 1  AP2
bit 2  MPP
bit 3  ACP
```

A payment is allowed only if (a) the rail's bit is set in the session binding and
(b) a mandate covers the `pay:<rail>` scope. Either failing denies the payment.

## Error responses

| Status | Meaning |
|--------|---------|
| `401` | session not verified (unbound, expired, revoked, or agentId mismatch) |
| `403` | mandate gate failed (missing proof, expired, or scope not covered) |
| `404` | unknown upstream server (A2T) |
| `428` | this gateway needs an `Idempotency-Key` (`XCP_REQUIRE_RETRY_KEY`) |
| `502` | upstream MCP server unreachable |

Bodies are `{ "error": "XCP: <reason>" }`. They do not say which host or address failed: that is
in the gateway's own log.
