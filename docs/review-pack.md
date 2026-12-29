# Security review pack

This is the starting point for an independent review of XCP. It states what XCP
promises, where in the code each promise is kept, what it deliberately does not
defend against, and what our own adversarial testing covers. XCP has **not**
had an independent audit; this pack is written to make one cheaper, not to stand in
for it.

Everything here is reproducible offline. `make test` runs the whole suite; the test
files named below are the evidence for each claim.

If you are thinking of reviewing it, start with [what we'd like you to look
at](review-request.md).

## What XCP promises

1. **A caller is who its certificate says.** A governed call is bound to the
   certificate on the connection, not to a header the caller typed.
2. **An agent cannot grant itself authority.** Every action is checked against a
   mandate signed by a delegator the operator trusts, naming that agent, in scope and
   in date.
3. **Institutional policy is deny-by-default and cannot be talked around.** The same
   check runs on tool calls, delegations, tool chains and relayed calls.
4. **Authority only narrows across a boundary.** A delegation to another node carries
   less than the origin verified, never more, and is bound to one task, one
   destination, and a short expiry.
5. **A node cannot be aimed at internal infrastructure.** Outbound fetches are checked
   against the resolved address, and the metadata and loopback ranges are never
   reachable.
6. **The record of what happened cannot be quietly changed.** Every decision is in a
   hash-chained journal; tampering shows against any checkpoint held elsewhere.
7. **A control the operator asked for is never silently absent.** A production node
   refuses to start if it cannot enforce what its profile claims.

## Where each promise is kept

| Promise | Enforcement point | Evidence |
|---|---|---|
| 1 Certificate binding | `_on_wire` in `core/gateway/xcp_gateway.py`, `core/gateway/tls.py` | `tests/test_oauth.py` |
| 1 The same, over QUIC | `core/fastpath/quic.go` | `tests/test_quic.py` |
| 2 Signed mandate | `protocol/mandate.py:refusal`, `check_mandate` | `tests/test_mandate.py`, `tests/test_adversarial.py` |
| 3 Policy | `policy/language.py:evaluate`, `_policy_check` | `tests/test_engine.py`, `tests/test_adversarial.py` |
| 4 Delegation narrowing | `federation/delegation.py:admit`, `narrow_tier` | `tests/test_delegation.py`, `tests/test_adversarial.py` |
| 5 Egress guard | `security/xcpsec/egress.py:check_url` | `tests/test_adversarial.py` |
| 6 Journal | `telemetry/journal.py` | `tests/test_trace.py` |
| 7 Fail-to-start | the production block in `core/gateway/xcp_gateway.py` | `tests/test_oauth.py`, `tests/test_lane.py` |
| Approved tools | `trust/toolpins.py`, `_pin_check` | `tests/test_lane.py` |
| Rate limits | `trustfirewall/limits.py` | `tests/test_limits.py` |
| Kill switch (survives restart) | `LocalRegistry`, `trust/brakes.py:revoke` | `tests/test_brakes.py` |

## Vulnerability scan

Run on the current tree. Reproduce with the commands shown.

- **Dependencies** — `pip-audit` against every `requirements.txt`: no known
  vulnerabilities.
- **Static analysis** — `bandit` across the Python packages: no high-severity
  findings. The medium findings are `urllib` fetch sites in the CLI, triage and
  connector-loading code, none on the request path. The two that fetch third-party
  specifications (`connectors/sources.py`, `xcp wrap`) check every redirect hop; the
  rest call node addresses the operator supplies and are not guarded. DNS rebinding is
  prevented for peers, which are reached at the address that was checked, and not on
  these two paths.
- **Secrets** — `detect-secrets` and a history scan: no live credentials. The matches
  are template placeholders (`connectors/catalog/*.yaml`), test fixtures, and the
  documented dev-only keys called out in `SECURITY.md`.
- **Supply chain** — the published image is pinnable by digest and the release
  workflow signs it; see `.github/workflows/release.yml` and `tests/test_packaging.py`.

## Adversarial, red-team and penetration testing

These take the view of each foothold a reviewer cares about. The scenarios are
encoded as tests in `tests/test_adversarial.py` — each asserts the attack
is **refused** — and the live-gateway equivalents are in `tests/test_lane.py`,
`tests/test_oauth.py` and `tests/test_private_federation.py`. A sample of the defences
was mutation-checked (removed, to confirm a test fails); not every row below was.

| Foothold | What was attempted | Outcome |
|---|---|---|
| Rogue agent | Forge or normalise an identity header; sign its own mandate; replay another agent's mandate; widen a signed mandate; present one with no sound expiry or scope | Refused at the parser and the mandate check |
| Rogue agent | Reach an unmentioned action; exceed or omit a limited amount; reach a high-floor act from a low tier; slip an irreversible act past the human check | Refused by policy (deny-by-default) |
| Malicious peer | Redeem a delegation at the wrong destination; substitute the task; present a ticket from a non-peer or a stranger's signature; loop a delegation; use an expired ticket | Refused by `admit`; narrowing never widens |
| Malicious tool server | Serve a tool nobody approved, or change an approved tool's definition | Refused by the approved-tool pin |
| Stolen upstream credential | Relay a credential to a different upstream than it was bound to | Refused by `_check_upstream_credential` |
| Hostile position on the network | Aim the gateway at cloud metadata or loopback, even inside a declared private range; smuggle credentials in a URL; use plain HTTP | Refused by the egress guard |
| Anyone on the port | Call an admin endpoint without the token | Refused; the token compare is constant-time |

None of these produces an escalation. That is a statement about this code and
these tests, not a clean bill of health: the review is what establishes that.

### Hostile requests to the running apps

| Attack | What stops it | Test |
|---|---|---|
| A body of any size, or one that trickles in for ever | Size caps before reading; time limits for headers and body | `test_hardening.py` |
| Slow calls or connections that pile up | Limits in flight for each agent, and on connections | `test_hardening.py`, `test_limits.py` |
| A revoked agent that spells its footprint differently | One canonical form for the kill switch and the chain read | `test_hardening.py` |
| Malformed or wrongly typed input, to any gateway | A 400, never a crash | `test_hardening.py` |
| A specification that puts code or paths into a generated wrapper | Specification text is data; path values are escaped | `test_hardening.py` |
| Replicas that each allow the full budget | Shared counts and kills | `test_shared.py` |

### Over QUIC

`tests/test_quic.py`, against the compiled gateway. Eleven safeguards in `quic.go` were
removed one at a time, and a test failed each time.

| Attack | What stops it |
|---|---|
| A call sent before the handshake is over, or recorded and sent again | No early data, no session tickets |
| No certificate, or one from another CA | The handshake fails, so nothing is there to ask |
| Many first packets with false senders | An address has to answer before anything is kept or spent |
| A hundred calls in one connection, to get round the connection limits | Each call counts as a connection |
| Calls begun and dropped as fast as possible (the HTTP/2 "rapid reset") | The connection is closed after a hundred; other agents go on |
| Noise, and damaged first packets | Dropped |
| A body that never arrives, large headers, a 17 MB body | The same limits as over TCP |
| Admin endpoints and metrics, asked for over QUIC | They are not there |
| A connection agreed without ML-KEM when `XCP_PQ=require` | Refused |

`tests/test_xcp_quic.py` does the same for the Internet-Draft's own format, which no gateway
uses: segments relayed from one connection to another, taken over by another agent, or sent
after the end.

### Whose word is taken for what

`tests/test_trust_boundary.py`: a credential that claims a higher tier or somebody else's
certificate, the same credential or ticket twice, a ticket for one tool used for another, a
peer whose name changes its address after the check, a relayed answer that was altered on
the way, an escrow released by a stranger, and errors that would name internal hosts.

## What XCP does not defend against

Stated plainly so a reviewer spends time where it matters, and expanded in
`docs/security.md`:

- **It cannot read an agent's intent.** It compares what an agent does with the
  purpose a person signed; an agent that misbehaves within its purpose raises an alert,
  not a refusal.
- **It cannot vouch for what a tool does.** A server that keeps an approved
  definition and changes its behaviour passes the pin.
- **The content scanner matches known phrasings only.** A novel prompt injection gets
  past it; it is an alert, never a gate.
- **Replicas are one gateway only with `XCP_SHARED_STATE`** (`trust/shared.py`). Without
  it a second replica doubles budgets and limits. With it Redis is trusted: whoever can
  write to it can lift a revocation or approve a call.
- **It stops new calls, not work already sent upstream.** A kill switch blocks the
  next call; it cannot recall one in flight.
- **A flood from many addresses is not stopped here.** Each process holds at most 256
  connections for one address and 1,000 in all, so enough addresses can fill it. Use your
  load balancer or network rules for that.
- **Sharing stops at some edges.** A kill made by a Node gateway is not seen by the Python
  ones, and connections are counted per process.
- **Generated wrappers do not update themselves.** Generate them again after an upgrade.
- **The Node gateways are study pieces.** They verify mandate signatures and
  certificates, keep Hell and Hearth apart, and refuse anything in Heaven, but have no
  policy, brakes, journal or OAuth. Signatures are checked with `@noble/curves` 2.3.0, a
  release its authors say Trail of Bits audited. The layout of what is signed was written
  here and matches Python on every case in `tests/test_node_trust.py`.
- **No bound token from a live Entra tenant has been tried.** The issuer and keys are
  compared with Microsoft's live service every week; tokens come from a local issuer.

## How to reproduce

```bash
pip install -r requirements.txt
make test                                   # the whole suite
python tests/test_adversarial.py            # the scenarios above
python tests/test_hardening.py              # hostile requests
python tests/test_trust_boundary.py         # whose word is taken for what
pip install pip-audit bandit detect-secrets
pip-audit -r requirements.txt
bandit -r core trust telemetry protocol policy trustfirewall federation security/xcpsec
```
