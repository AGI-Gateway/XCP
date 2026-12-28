# The external review, finding by finding

In December 2026 an outside reviewer read the source of `main` and reported twelve
findings, numbered XCP-EA-01 to XCP-EA-12. This page says what we found when we checked each
one, what changed, and where we disagree.

**What kind of review it was.** It was made by an AI model that read the code and did not run
it. It is not an independent security audit, and XCP still has not had one. The findings were
checked by the project itself, so ask us for the test and not for our word: every fix has one in
`tests/test_external_review.py`, unless another file is named.

## The findings

| Finding | Is it true? | What changed |
|---|---|---|
| **01** The firewall library believed what a credential said of its own signer, tier and spending cap | **Yes, critical.** Anyone could sign one with their own key. It was in `trustfirewall`, which the gateways do not use for this | The key, the highest tier and the cap come from the operator or a registrar (`trust_agent`, `resolve=`). An unknown agent is refused. `verify` without an expected signer reports a problem |
| **02** The same credential could be sent twice | **Yes** | A credential for a call that changes something works once, also across threads and, with `replay.Shared`, across firewalls. If that memory cannot be asked, the call is refused |
| **03** Missing policy meant yes | **Yes** | No policy refuses. A lattice that cannot be loaded raises an error. `posture="observe"` warns when it starts |
| **04** The firewall did not compare the certificate with the connection | **Yes, in the library.** The gateways end TLS themselves and do compare | `decide` needs the certificate of the live connection. Behind a load balancer, the edge signs what it saw (`trustfirewall.edge`) |
| **05** Delegation could be taken for execution | **Partly.** "Authorized" and "delivered" were already apart, but the destination's answer was unsigned | The destination signs *accepted*, *refused*, *executed*, *failed* or *unknown* for one ticket. The sender reports a step only if the signature holds |
| **06** An upstream credential could go to the wrong server | **Partly.** See [where we disagree](#where-we-disagree) | New: `XCP_SEALED_CREDENTIALS_ONLY=1` |
| **07** Errors told callers about internal hosts | **Yes**, Python and compiled gateway | Callers get a plain sentence. The details go to the gateway's own log |
| **08** No machine-readable security status | **Mostly there already.** The production profile refuses to start without its controls, and `/health` lists what is in force with the policy's digest | The firewall library has `status()` |
| **09** Payment, delivery and result are different proofs | **Yes** | [The table below](#what-each-proof-shows). Escrow and bundles now need the keys both sides agreed on |
| **10** How fast a revocation works was not written down | **Yes** | [The table below](#how-fast-a-revocation-works) |
| **11** Delegated authority must only shrink | **It did**, and is tested in `tests/test_delegation.py` | The chain must now also start with a key you named |
| **12** Tools must be tied to a server and a definition | **They are:** `XCP_TOOL_PINS` ties each tool to its server's address and a digest of its definition, and refuses on a change (`tests/test_adversarial.py`) | Nothing |

## What we found while checking

The review pointed at patterns, and the same ones were elsewhere:

- **A captured delegation ticket could be used again** at `/v1/a2a/accept` and
  `/v1/tool/relay` for up to two minutes. It has a number that nothing looked at. A ticket now
  works once.
- **A ticket for one tool could be relayed to another** if a peer signed such a pair. The scope
  and the tool must now match.
- **An escrow could be released by anyone who said the payer's number,** and a delivery signed
  by any key counted. Both now need the keys agreed when the escrow opened.
- **Six signature checks were skipped without a word if the signature library was missing.**
  They now refuse.
- **A peer's name was looked up twice,** once to check the address and once to connect. A name
  that changed its answer in between got past the check (DNS rebinding). Now the address that
  was checked is the one connected to.

## Where we disagree

**Credentials (06).** The review asks the gateway to check whom an upstream credential was
issued for. The gateway never reads these credentials, on purpose: what it does not read it
cannot leak. It checks the destination that the agent names. Proof is possible only
if the credential is [sealed](vault.md) for one server, because then nobody else can open it. So you can
now refuse all others. The default stays as it was, because most servers take ordinary keys.

**Retry keys.** A call without an `Idempotency-Key` that is sent twice happens twice.
`XCP_REQUIRE_RETRY_KEY=1` refuses such calls. It is off by default, because ordinary MCP
clients do not send one.

## What each proof shows

None of these follows from another.

| Question | What answers it | Who says so |
|---|---|---|
| Was it allowed? | The gateway's journal | The gateway |
| Did the other node take it on, or do it? | A signed [delegation statement](protocol.md#a2a-agent-agent) | The other node |
| Did the tool server do it? | Nothing. MCP answers are unsigned | — |
| What was handed over? | A [receipt](receipts.md) | The payee |
| Did the payer accept it? | The payer's signature on that receipt | The payer |
| Did money move? | The payment rail, never XCP | The rail |
| Is the result any good? | A person, or a test of yours | Whoever checks |

A signature shows who said something. It does not make it true.

## How fast a revocation works

| Where the agent calls | A kill or revocation is obeyed |
|---|---|
| The gateway it was made at | By the next call |
| Other Python gateways on the same `XCP_SHARED_STATE` | By the next call. If Redis cannot be reached, calls are refused |
| Other gateways without shared state | Never. Tell each one |
| The registry contract, with a verifier (`XCP_VERIFY_URL`) | Within `XCP_CACHE_TTL`, 30 seconds unless changed, after the block |
| A group of compiled gateways | The one that hears it tells the agent's home, which decides every call |
| Node gateways | They obey the shared list. A kill made at a Node gateway is not seen by the others |
| Peers in other organisations | They are not told about agents. A ticket already sent is good for up to two minutes, once |
| A mandate or OAuth token that runs out | By the next call |

A call that has already left cannot be called back.

## What is still open

- **No person or firm has audited this code or its contracts,** and nobody outside has tried to
  break into a running deployment.
- **Delegations cannot be cancelled,** and a destination that accepts a task over
  `/v1/a2a/accept` does not report later whether it was done. Only relayed tool calls are signed as executed.
- **A replayed answer to a relayed call has no statement.** The first answer had it.
- **Builds are signed, listed and traced, but not reproducible** bit for bit.
- **The Node gateway has neither new setting,** and refuses to start if you ask for one.

## If you use the libraries

These calls changed, because the old ones could not be used safely:

| Before | Now |
|---|---|
| `verify(cred, …)` | `verify(cred, …, expected_signer=ADDRESS)` |
| `TrustFirewall().decide(headers, body, server_host=…)` | also `trust_agent(…)` first, and `peer_footprint=…` |
| `verify_chain(chain)` | `verify_chain(chain, keys={"sponsor": ADDRESS, …})` |
| `open_escrow(task)` | `open_escrow(task, payee_address=…, payer_address=…)` |
| `escrow.accept(payer)` | the payer signs with `accept_receipt` first |

Callers of the gateways need to change nothing. Two gateways that delegate to each other can be
updated one at a time: until both are, the sender reports `delivered` and says that evidence is
missing.
