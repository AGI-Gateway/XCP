# Security review pack

This is the starting point for an independent review of XCP. It states what XCP
promises, where in the code each promise is kept, what it deliberately does not
defend against, and what a first pass of adversarial testing found. XCP has **not**
had an independent audit; this pack is written to make one cheaper, not to stand in
for it.

Everything here is reproducible offline. `make test` runs the whole suite; the test
files named below are the evidence for each claim.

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
  connector-loading code; each already runs behind the egress guard
  (`security/xcpsec/egress.py`) or operates on operator-supplied input, and none is on
  the request path.
- **Secrets** — `detect-secrets` and a history scan: no live credentials. The matches
  are template placeholders (`connectors/catalog/*.yaml`), test fixtures, and the
  documented dev-only keys called out in `SECURITY.md`.
- **Supply chain** — the published image is pinnable by digest and the release
  workflow signs it; see `.github/workflows/release.yml` and `tests/test_packaging.py`.

The one credential a reviewer should note is operational, not in the code: a GitHub
token was exposed in plaintext earlier in this project's life and carries admin and
delete scopes. It must be rotated; it is not used by any code here.

## Adversarial, red-team and penetration testing

A first pass took the view of each foothold a reviewer cares about. The scenarios are
encoded as regression tests in `tests/test_adversarial.py` — each asserts the attack
is **refused** — and the live-gateway equivalents are in `tests/test_lane.py`,
`tests/test_oauth.py` and `tests/test_private_federation.py`. Each defence was also
mutation-checked: removing it makes a test fail.

| Foothold | What was attempted | Outcome |
|---|---|---|
| Rogue agent | Forge or normalise an identity header; sign its own mandate; replay another agent's mandate; widen a signed mandate; present one with no sound expiry or scope | Refused at the parser and the mandate check |
| Rogue agent | Reach an unmentioned action; exceed or omit a limited amount; reach a high-floor act from a low tier; slip an irreversible act past the human check | Refused by policy (deny-by-default) |
| Malicious peer | Redeem a delegation at the wrong destination; substitute the task; present a ticket from a non-peer or a stranger's signature; loop a delegation; use an expired ticket | Refused by `admit`; narrowing never widens |
| Malicious tool server | Serve a tool nobody approved, or change an approved tool's definition | Refused by the approved-tool pin |
| Stolen upstream credential | Relay a credential to a different upstream than it was bound to | Refused by `_check_upstream_credential` |
| Hostile position on the network | Aim the gateway at cloud metadata or loopback, even inside a declared private range; smuggle credentials in a URL; use plain HTTP | Refused by the egress guard |
| Anyone on the port | Call an admin endpoint without the token | Refused; the token compare is constant-time |

Nothing in this pass produced an escalation. That is a statement about this code and
these tests, not a clean bill of health: the review is what establishes that.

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
- **One gateway holds budgets, approvals and the journal.** Running a second replica
  doubles budgets and splits the journal.
- **It stops new calls, not work already sent upstream.** A kill switch blocks the
  next call; it cannot recall one in flight.
- **The reference Node gateways do not verify mandate signatures**; the Python gateway
  is the enforcement reference.
- **Not tested against a live Entra tenant.** Certificate-bound tokens are exercised
  against a local issuer only.

## How to reproduce

```bash
pip install -r requirements.txt
make test                                   # the whole suite
python tests/test_adversarial.py            # the scenarios above
pip install pip-audit bandit detect-secrets
pip-audit -r requirements.txt
bandit -r core trust telemetry protocol policy trustfirewall federation security/xcpsec
```
