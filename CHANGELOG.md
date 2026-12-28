# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/). This project uses
semantic versioning once it reaches 1.0. Until then, minor versions may break.

> **Note on history.** The git log was squashed to a single commit for a clean
> public record. This file is the record of what that history contained; the
> commit log no longer is.

## [Unreleased]

First public release. Everything below is new.

### After an outside reading of the code

An AI model read the source and reported twelve findings. Each one, and what we did, is in
`docs/external-review.md`. It is not an audit.

- **Fix, critical: the firewall library believed a credential about itself.** An agent could sign
  its own tier and spending cap with any key. Those now come from you or a registrar.
- **Fix: things that should work once work once:** request credentials, and delegation tickets.
- **Fix: no policy, or no signature library, now means no.**
- **Fix: a peer whose name changes its address between check and connection** gets nowhere.
- **Fix: escrow needs the keys that both sides agreed on.**
- **Fix: errors no longer name internal hosts** to callers.
- **The other node signs what it did** with a delegated task or a relayed call.
- New settings: `XCP_SEALED_CREDENTIALS_ONLY`, `XCP_REQUIRE_RETRY_KEY`. Both are off.
- **Breaking, for users of the libraries:** `verify`, `verify_chain`, `open_escrow` and
  `TrustFirewall` need to be told whose key is whose.

### Ready for quantum computers

- **Every XCP signature can be a hybrid**: secp256k1 and ML-DSA-65, and both must hold.
  Give a signer a hybrid key and put its new name on the list; nobody can cut the new half
  off. Python, compiled and Node gateways agree. See `docs/post-quantum.md`.
- **Credentials are sealed with ML-KEM-768 as well as X25519.** Old sealing keys still open
  what was sealed to them.
- **`XCP_PQ=require`** refuses connections and signatures that rest on a curve alone.
  `python -m protocol.pq` shows where you stand. TLS already used a hybrid wherever both
  sides could.
- Lists of who may sign are checked for typos in every setting. Needs `cryptography` 48.

### Many times faster, on every core

- **A compiled gateway** (`ROLE=fast`), written in Go. It carries about 7 times as many
  calls as the Python one on one core, with every check it has, and it uses all cores. It
  refuses to start with settings it cannot enforce. See `docs/compiled-gateway.md`.
- **It restarts in seconds.** Finished journal files are summed up beside them: 500,000
  calls came back in 0.8 seconds, not 12.
- **Several of them share the agents.** Each agent has one home that counts for it in
  memory, so adding machines adds speed and a budget is still one budget.
- **Waiting for Redis no longer stops the Python gateway.** Shared state is asked on
  threads (`XCP_SHARED_THREADS`). With Redis 0.5 ms away: 380 calls a second, before 60.
- **Fix: several gateways together could allow a purpose a few calls more** than its
  `reviewAfterCalls`.

### Works with ordinary MCP, and faster

- **Any MCP client can use the gateway**, at `/mcp`. It speaks 2026-07-28 and the older
  revisions. Before, a client had to know `/v1/a2t/call`.
- **Any MCP server can stand behind it.** Servers that need a handshake, a session or an
  event stream used to refuse every call.
- **Fix: one agent's cookies from a tool server were sent with the next agent's calls.**
  The gateway keeps none now.
- **About twice the calls per second** with light checks and 1.4 to 1.7 times with all of
  them: a mandate's signature is verified once, and HTTP is handled by compiled code.
- **Honest numbers.** `docs/performance.md` gave 0.21 ms as the cost of XCP. The new
  figures are there and in `docs/scaling.md`.

### One full name

- **XCP stands for eXtended Control Protocol.** The code said "Multi-Model Secure Context Protocol" and
  the draft specification said "eXtended Context Protocol". Only the full name changed:
  settings, headers, packages, signed messages and `xcp` commands are as they were.

### Several gateways as one, and signatures everywhere

- **Shared state.** With `XCP_SHARED_STATE`, gateways share retries, budgets, approvals,
  limits, sessions, revocations and tiers through Redis. The production chart can then run
  more than one replica.
- **Hearth and Heaven need a signed mandate.** A gateway with `XCP_PURPOSES` and no
  `XCP_MANDATE_SIGNERS` now keeps every call in Hell.
- **Node gateways check signatures, certificates and purposes.** They refuse Heaven.
- **Slow requests are cut off:** 10 seconds for headers (`XCP_HEADER_TIMEOUT`), 30 for the
  body (`XCP_BODY_TIMEOUT`).
- **Open connections are capped:** 256 for one address (`XCP_MAX_CONNECTIONS_PER_ADDRESS`)
  and 1,000 for a process (`XCP_MAX_CONNECTIONS`). With TLS they count from the moment they
  arrive, and a handshake has the same 10 seconds. Needs uvicorn 0.36.
- **Node gateways and generated wrappers share their limits** through `XCP_SHARED_STATE`.
  An agent revoked at a Node gateway can no longer open a new session there.
- **The Node gateways check signatures with an audited library**, `@noble/curves` 2.3.0, and
  not code of our own. Run `npm ci` in `core/gateway-ts` first.
- **`python -m trust.oauth check`** tests your sign-in settings, and a token, against the
  real identity provider.
- **The kill switch has its own allowance.** Strangers at the same address could use it up.
  Wrong admin tokens are now metered.

### Hardening from a second test pass

- Request bodies are capped before they are read (1 MiB; 16 MiB where tool arguments
  travel). Larger requests get 413.
- The per-tier concurrency limit is now applied to calls in flight. An agent exceeding
  it gets 429.
- A revoked footprint stays revoked however it is spelled, and an on-chain verifier no
  longer truncates a long footprint onto another session.
- Malformed requests get 400, not 500.
- Specification fetches check every redirect hop.
- The Node gateways survive any request body, mandate or URL; before, one request
  could end the process. They now cap calls in flight and answer 413 when a body is
  too large.
- **Regenerate wrappers made with `xcp wrap`.** A specification could write code into
  its own wrapper, and a path value could reach a different endpoint. New wrappers
  also cap request size and calls in flight (`XCP_WRAPPER_MAX_PER_AGENT`,
  `XCP_WRAPPER_MAX_IN_FLIGHT`). A path value containing `/` is now sent as `%2F`.

### Security review pack

- **A reviewer's starting point** in [docs/review-pack.md](docs/review-pack.md): the
  promises, where each is enforced, the scan results, and the adversarial, red-team and
  penetration scenarios as regression tests in `tests/test_adversarial.py`.

### The paved lane

- **Fixed:** a revoked agent could open a new session after the gateway restarted.
  Revocations are now kept in `XCP_BRAKES_DB`.
- **Approved tools.** A person signs each tool's full definition. A tool that isn't on
  the list, or that changed since, is refused (`XCP_TOOL_PINS`). Agents can read the
  approved text from `GET /v1/tools`. See [docs/production.md](docs/production.md).
- **Audit export.** `ROLE=shipper` sends the journal to a security tool as JSON or
  Splunk events. It retries until each record is accepted.
- **A locked-down Helm mode**, `production.enabled`. It won't render with a control
  missing. `scripts/trial-install.sh` tries it on a throwaway cluster. All pods stop mounting a Kubernetes token, and gateway volumes are writable
  by the image's user.

### Tracing and the journal

- **One trace per workflow.** The gateway keeps the caller's W3C `traceparent` and
  passes it to tools and other gateways. See [docs/tracing.md](docs/tracing.md).
- **A tamper-evident journal** of every call, refusal and result. A call that can't be
  recorded isn't made. **The production profile requires `XCP_JOURNAL`.**
- **Suspicious tool results are marked**, or withheld with `XCP_TOOL_RESULTS=withhold`.
- **Alerts** when an agent strays from its signed purpose or its usual behaviour. They
  never stop a call.
- **Fixed:** a long run of blank lines could hang `xcpsec`'s content scanner.

### The brakes

- **Approvals.** Policy already refused irreversible calls for want of a person's
  approval, with no way to give one. An approver can now sign that exact call, for one
  use. See [docs/brakes.md](docs/brakes.md).
- **Running budgets.** `and N per day` in a policy, and the trust lattice's published
  ceilings, are now added up over 24 hours for each agent.
- **Safe retries.** `Idempotency-Key` runs a call once and replays the answer.
- **Loop breaker.** Repeated or repeatedly failing calls are paused.
- **Policies may refuse more than before.** A `[costly]` rule needs a person's
  approval unless it names an `undo`. A rule with a limit refuses a call that states no
  amount or currency; it used to let it through. `effect: require_approval` was read as
  "allow" and now means what it says.
- **The production profile requires `XCP_BRAKES_DB`** when `XCP_POLICY` is set.

### Signed mandates

**Breaking.** An agent could write its own permissions. The gateway read a
mandate's scopes without asking who signed it, and the verifier recovered the
signature without comparing it with anyone.

- **A mandate must now be signed by a delegator the operator trusts**
  (`XCP_MANDATE_SIGNERS`, or the session's on-chain mandate root) and must name the
  agent it was given to. It is EIP-712 domain version 2, so mandates signed before
  this need signing again. The production profile will not start without it.
- **`sign_mandate`** takes the agent's footprint where it took the delegator's
  address, which it now derives from the key. `python -m protocol.mandate sign`
  does the same from a shell.
- **The verifier's `/admin/*` endpoints need `XCP_ADMIN_TOKEN`.** They had no login.
  Its `/mandate` takes the footprint and uses its own mandate root, not the caller's.
- **Policy applies to delegations, tool chains and relayed calls**, not only direct
  tool calls. A deployment with `XCP_POLICY` must allow the ones it uses.
- **In production without a registry, policy names an agent by its certificate**,
  because the agent chose its own number.
- **Fixed:** agents confirmed by a verifier had no tier, so they were rate-limited as
  strangers and refused by every policy. They now stand at A1×H0.
- **Fixed:** the kill switch did nothing for sessions held by a verifier, and on the
  verifier it reported success in on-chain mode while leaving the session alive.

### Certificate-bound OAuth and Entra

- **Heaven now needs proof on every call**: an access token from Microsoft Entra ID
  or another RFC 8705 issuer, bound to the certificate on the connection and
  carrying the `XCP.Heaven` role. See [docs/heaven.md](docs/heaven.md).
- **The gateway can end TLS itself** (`XCP_TLS_CERT`). It then refuses a caller whose
  footprint is not the certificate it connected with. Until now the footprint was
  whatever the caller claimed.
- **Fixed:** the production profile without a verifier started but refused every
  session, so the README's example could not work. The `mtls` and `oidc` registrars
  now open sessions for callers they can check.
- **Fixed:** an agent could reopen a session that a person had revoked.

### Tiers by authentication

- **`xcp catalog --auth-tiers`** places every catalog entry in Hell, Hearth or
  Heaven by how it authenticates, and `--reach` prints the matching `XCP_REACH`
  list. Curated connectors now record how long their tokens last and where that is
  documented. No entry qualifies for Heaven, and 7,977 are undetermined.

### Purpose and the three tiers

- **`XCP_PURPOSES`** turns on standing. A call that serves a purpose a trusted
  person signed stands in **Hearth**. Anything else stands in **Hell**, and is
  killed on its first conflict with a mandate, policy, argument check or cited
  law. **Heaven** needs every judge's signature and is lost on a conflict.
- **`XCP_REACH`** places tools and agents in the same tiers. A workflow can serve
  its own tier or any below it, never one above. Reach narrows a mandate and adds
  nothing to it. See [docs/purpose.md](docs/purpose.md) for what this does not
  prove.

### Private federation — reachability and trust anchoring

Two controls made a private federation — several datacentres inside one
organisation — impossible to run under the production profile. Neither was a
missing feature; both were defences tuned for the public federation, where peers
are mutually suspicious strangers on routable addresses.

- **`XCP_PRIVATE_PEER_CIDRS`** declares the internal ranges that may hold peers.
  Reaching a peer on a private address previously required
  `XCP_ALLOW_INSECURE_PEERS=1`, which also accepted plain-HTTP peering and which
  the production profile refuses to start with — so the only setting a private
  federation could use was the one the profile rejected. The flag is now two
  decisions, and the scoped one is safe in production.

  Declaring a range is narrower than disabling the guard in ways that are
  tested, not asserted: a host resolving outside every declared range is still
  refused, so an attacker-controlled hostname cannot reach anywhere new; and
  loopback, link-local, cloud-metadata and CGNAT addresses stay refused **even
  when a declaration contains them**, so a range cannot be used to aim the
  gateway at its own admin surface. Declarations broader than /8 (IPv4) or /7
  (IPv6) are refused as a disguised bypass, and a malformed entry stops the node
  rather than silently narrowing what the operator declared. TLS is unaffected.

- **`XCP_PEER_CA_BUNDLE`** declares who signs this federation's peers. The
  footprint binding in `verify_node_record()` is a pinning construction and is
  indifferent to the signer, but chain validation ran first and ran against the
  ambient system store — so an internal CA failed *before* pinning was reached
  and a private federation could not peer at all.

  The bundle **replaces** rather than augments the public roots. Augmenting was
  the softer default and the wrong one: setting the variable is a statement
  about who signs your peers, and leaving the public roots trusted would accept
  a mis-issuance for an internal name on a first peering — the one moment
  pinning cannot help. An unreadable or empty bundle stops the node, because
  falling back would leave the operator believing peers are verified against
  their own CA.

- **`federation/peerfetch.py`** is now the only path to a peer. Both halves of
  peering built their own client with the ambient trust store; the handler's
  client is also where TLS verification was once disabled outright. The module
  owns the trust anchor, the redirect refusal and the size cap, and the
  certificate handshake moved off the event loop — inline, a peer that accepted
  a connection and stalled held the whole gateway for the timeout, which
  matters more on a private federation where peering traffic is ordinary rather
  than rare. Scoped deliberately: upstream tool calls keep the public trust
  store, so declaring an internal CA does not break external APIs.

- `/health` reports the posture (`privateFederation`: counts only) and
  `/v1/federation/trust` reports the detail behind the admin token — the
  declared ranges are a map of where an organisation keeps its gateways, which
  is the reconnaissance step. `xcp triage` honours the bundle, so diagnostics
  no longer report every check unreachable against an internal node.

### Private federation — cluster membership without a chain

`NodeRecord.cluster_id` carried a comment that was also an admission —
*"membership root is on-chain, roster is not"*. Clusters existed only in
`NodeRegistry.sol`, so an organisation federating three of its own datacentres
could not use them without deploying and paying for a contract.

- **`federation/cluster.py`** is the off-chain equivalent: a `ClusterCharter`
  signed by the organisation's own authority key, committing to the member set
  with a Merkle root and carrying no roster. The same file goes to every node
  without publishing who is in the cluster, and `to_dict()` is asserted to
  contain no member id rather than left to review.

- **Whose charter decides.** A peering node verifies an incoming member's proof
  against the root in the charter *it* holds, never against one the claimant
  supplies. That removes charter substitution as an attack: there is no "which
  charter do we believe" question, because only one of them is ours.

- **Removal needs no revocation.** To remove a node the authority re-issues at
  a higher epoch with a root that excludes it. The departed node still holds a
  proof the authority genuinely issued, and it stops verifying against the root
  its former peers hold — no revocation list, no gossip, nothing to wait out.
  Tested end to end, and tested with the epoch forged, so the defence is shown
  to rest on the proof rather than on the epoch check being a diagnostic.

- **The root is the on-chain root.** Byte-compatible with
  `NodeRegistry.verifyMembership` — sorted-pair keccak over raw node_id leaves
  — so a deployment can federate privately now and anchor the identical charter
  with `upsertCluster` later, or run both off one root. Asserted against an
  independent transcription of the Solidity loop, not assumed.

- **A one-member cluster would have published its only member.** A Merkle root
  over a single leaf *is* that leaf, so the root field would have held the
  roster it exists to avoid holding. Trees are padded with random leaves, which
  is transparent to both verifiers and keeps the tree's shape from leaking the
  real member count.

- **`scripts/cluster-charter.py`** is the authority's side: `init` creates the
  key, `issue` signs a charter and writes each member its own proof, `verify`
  checks either. Carrying `members.json` forward keeps the root stable when the
  member set has not changed, so re-issuing to bump a policy hash does not
  invalidate every proof for no reason anyone asked for.

- Enforced in the gateway rather than available as a library: a closed cluster
  refuses a peer with no claim, a stale proof, or another node's claim, and the
  check runs before the peer is recorded. A charter that does not verify stops
  the node — starting without it would leave a closed cluster accepting any
  peer, which is the one outcome it exists to prevent. A claim for a different
  node also stops the node, which catches a membership file copied between
  datacentres.

### Private federation — gated discovery

`/.well-known/xcp-node.json` is unauthenticated by RFC 8615. That is right for
a public node, where it is the entire bootstrap, and it publishes the inside of
a private one: node ids, gateway URLs, operator, certificate bindings, seed
peers — everything an attacker would use to map the estate.

- A node in a **closed cluster** now serves a **reduced record** to callers
  that have not proved membership: domain, protocol versions, and the cluster
  id so the caller knows what to prove. An authorization split on the one
  resource rather than a second, non-standard path — RFC 8615 reserves the
  path, not the response. `NodeRecord.PUBLIC_FIELDS` is an allowlist, because
  a denylist would leak every field added later.

- **The full record needs proof of possession, not a bearer token.** A
  membership claim is a static document, so gating on the claim alone would
  make possession access. `XCP-Cluster-Access` carries the claim plus an
  EIP-712 signature from the key the claim names, over a payload bound to the
  audience and expiring in 60 seconds. Replaying it at another node fails on
  the audience; replaying it later fails on the expiry; a member cannot mint
  itself a longer-lived one, because the verifier refuses a TTL above the
  ceiling — the expiry is the only thing bounding replay. The signature commits
  to a digest of the proof, so a member cannot sign once and then substitute a
  stale proof.

- **Removal now costs discovery as well as peering**, out of the same epoch
  bump. A removed node's proof stops verifying here too, so it can no longer
  read the record it would need in order to attempt peering.

- Every refusal returns the identical reduced record. A precise complaint would
  tell an unauthenticated caller which part of their credential was wrong,
  which is a probing oracle; the reason goes to the audit log, where the
  operator can see it. Tested by comparing the responses to four different
  failures byte for byte.

- Gating would have broken federation in both directions — each node fetching
  a reduced record with no certificate binding, and refusing the other for a
  reason that has nothing to do with the peer. The peer fetcher now presents
  this node's own membership, minted per fetch and bound to the domain being
  asked. When a peer does refuse, the diagnostic says membership rather than
  surfacing as "could not retrieve a valid peer record", which would send an
  operator looking at the network.

- `XCP_NODE_RECORD_PUBLIC=1` keeps a node discoverable despite a closed
  cluster — a public-facing gateway inside a private organisation, or one under
  external monitoring. Marked as weakening a control, because it does.

### Cross-boundary A2A — authority that narrows at a boundary

`/v1/a2a/delegate` authorised a delegation and returned `accepted: true`, which
a caller could reasonably read as delivery. Independent review found it (B.4.5),
the handler's own comment admitted *"here we echo an accepted delegation"*, and
the fix at the time was to stop making the claim. That was a correction to a
false claim; the capability did not exist. Now it does.

- **`federation/delegation.py`** mints a `DelegationTicket` signed with the
  originating gateway's **node** key, asserting what that gateway verified: the
  agent, its tier, the scope, and a digest of the exact task. The destination
  redeems it at `/v1/a2a/accept`, and redemption is where the authentication
  the draft requires actually happens — six local checks, no third party.

- **Authority narrows and never widens.** The origin asserts what it verified;
  the destination decides what that is worth *there*. A ticket claiming A2xH2
  gets A1xH1 at a destination whose ceiling is A1xH1, and no originating
  datacentre can lift an agent above the destination's own ceiling. Narrowing
  is per leg rather than per cell, because what backs the agent and what backs
  the human are different claims — a destination that caps one has said nothing
  about the other. This is the invariant `oauth_bridge.widens()` already
  enforces when a grant becomes a mandate, applied to the hop between
  datacentres, where a widening would be most useful to an attacker and least
  visible to an operator. Tested across two processes, not just in the unit.

- **A ticket authorises one task, not a shape of task.** The task digest is
  signed, so whoever carries a ticket cannot choose what gets run. It is
  canonical rather than byte-wise, so two honest parties that serialise the
  same object differently still agree.

- Bound to one destination (lateral replay fails on the audience), expires in
  120 seconds, and an origin cannot mint itself a longer-lived one. The hop
  **path** is signed, not just its length — a hop able to rewrite history would
  hide where a delegation had been, and the loop check is only as good as the
  path it reads. `extend()` deliberately returns an *unsigned* ticket, so a
  caller that appends and forwards produces something `admit()` refuses.

- **Accepting delegations is off by default** (`XCP_A2A_ACCEPT`). A node that
  accepts them executes work on another datacentre's say-so, which an operator
  decides deliberately rather than inherits from an upgrade.

- `delivered` now means the destination answered — a refusal you heard is still
  a delivery — and `destinationDecision` relays its own verdict rather than
  summarising it, because it may have admitted at a narrower tier than this
  gateway asserted and the caller needs to see that.

- Every problem with a ticket is reported at once rather than one per round
  trip. A refused ticket still reports the tier it *would* have been granted,
  so an audit line tells an operator whether the ceiling is the problem.

### Site locality, data residency, and one egress gateway for the estate

Routing had a hop count and no notion of region, so multi-site latency
optimisation had nothing to optimise against. `XCP_UPSTREAMS` was per-gateway,
so every datacentre needed its own egress path and its own copy of every vendor
credential — as many copies of each secret as you have sites.

- **Locality is a cost; residency is a constraint**, and conflating them would
  have broken one or the other. A peer in another site is priced
  (`CROSS_SITE_COST`), not forbidden: when the local one is down, routing must
  still reach it, and a preference that cannot be overcome is an outage waiting
  for the local site to fail. A permitted-site list is enforced in
  `admissible()`, before optimisation, because a jurisdiction is not a quantity
  you can be compensated for crossing — this module's own rule being that a
  constraint which can be outweighed is a preference wearing a constraint's
  name. Residency therefore beats locality: a node in `dc1` whose list names
  only `dc2` routes to `dc2`.

- **The gap locality actually closes:** an untested peer has `latency_ms` 0.0
  and so looks *free*. Without a prior, a node rates a remote peer it has never
  called better than the local one it has measured, and finds out by sending
  traffic. A peer that declares no site counts as off-site, and fails residency
  outright — not knowing where a peer is is not the same as it being somewhere
  permitted, and defaulting the other way would make the control absent exactly
  when it matters.

- **Path diversity survives.** Locality narrows the pool to the local site,
  which is the point, and the tolerance band keeps operating inside it: four
  local peers hold an HHI under 0.3 over 600 selections. A site with one peer
  gives 1.0, which is a property of the deployment and now something an
  operator can see rather than infer.

- **A federated tool catalogue.** Nodes advertise which upstream servers they
  reach; a call to one this node lacks is routed to a peer that has it,
  preferring the nearest permitted site. The asking node never holds or sees
  the vendor credential — one place to audit, one rate limit against the
  vendor's quota, one copy of the secret to rotate. Both halves are off by
  default (`XCP_TOOL_RELAY`, `XCP_TOOL_FALLBACK`): relaying spends your own
  credential on another datacentre's say-so, and asking sends a call down a
  path you did not configure.

- A relay is authorised **exactly** as a cross-boundary delegation is, because
  it spends this node's credential: same ticket, same six checks, and it runs
  at the tier narrowed under this node's ceiling through its own mandate gate,
  argument firewall and limits. A node that does not relay advertises nothing,
  so it never becomes a candidate — you cannot aim a relay at a site that has
  not opted in — and the endpoint refuses a direct attempt as well. A relay
  does not forward onward.

- `site` and `serves` are withheld from the reduced node record. Which
  datacentres exist and what each can reach is the estate's egress map, which
  is the reconnaissance step before choosing what to attack.

### Test infrastructure

- Contract tests signalled "skip" by raising `RuntimeError("SKIP: …")`, which
  the file's standalone runner understands and pytest counts as a **failure**.
  On any machine without `solc` or `web3` that left eleven permanently red
  tests, which is worse than noise: it hides whether a change broke something.
  They now skip under both runners.
- Two security-audit tests asserted on source text — one greping a fixed
  2600-character window of a handler — and broke when peer fetching moved into
  its own module. The redirect test is now behavioural (a real redirecting
  server), and the certificate-retrieval invariant is asserted across the call
  chain. A companion test refuses a second HTTP client in the handler, which is
  how the first one came to have verification disabled.
- The gateway printed `federation disabled` and carried on when its node
  identity could not be built, which hid a real bug: a `NameError` from reading
  a setting defined further down the file came out as a feature being switched
  off, and every peering attempt then answered `federation not configured`
  without saying why. Setting `XCP_NODE_KEY` is an operator asking to
  federate, so failing to build the identity is now fatal.
- A grant in the OAuth bridge tests expired at a timestamp captured when the
  module was **imported**, so once the whole suite took longer than a minute
  the test failed for reasons unrelated to the OAuth bridge. It passed in
  isolation and failed in the suite, which is the shape of defect that trains
  people to re-run rather than look. The clock is now read when the test runs.
- `_gateway` in the private-federation tests applied its own defaults *after*
  the caller's overrides, so a test that set `XCP_NODE_KEY` silently got the
  default instead. It surfaced as the gateway refusing to start — correctly,
  because the membership claim then named a different node than the one
  running. The fixture had been masking what a caller asked for.
- The configuration-drift scan only saw environment variables passed to
  `getenv` as string literals, so a module tidy enough to name its variables
  was invisible to it — `XCP_PEER_CA_BUNDLE` was caught only because an
  unrelated literal happened to exist elsewhere. It now resolves module-level
  constants too, which is the difference between the registry being enforced
  and appearing to be.

### Second implementation

- **Node gateway** (`core/gateway-ts/`) written against the specification rather
  than ported from Python. **Passes the conformance suite 15/15**, which is the
  first evidence that the spec is implementable from the document and that the
  suite is a specification instrument rather than a regression test. CI runs it
  on every push.

### Delegation chains

- Sealed credentials can now be passed onward up to a budget the **originator**
  sets and no hop can raise. The chain is bound into the AAD, so a hop cannot
  rewrite the recorded path; loops are refused; and a recipient applies its own
  policy to which hops it accepts.
- Stated rather than overclaimed: re-sealing requires the intermediate hop to
  hold plaintext momentarily. The chain adds **accountability**, not secrecy
  from intermediaries. For secrecy from a hop, seal directly to the recipient.

### Security audit

Self-audit of the published tree before release: six findings, two critical, all
fixed with attack-reproducing tests. See [SECURITY-AUDIT.md](SECURITY-AUDIT.md).

- **Administrative authentication.** `/admin/revoke` previously had none — one
  unauthenticated request revoked any session. Now requires `XCP_ADMIN_TOKEN`,
  compared in constant time, and is **disabled** when unset rather than open.
- **Signed revocation.** The gossip endpoint took the originating peer's domain
  from the request body. With the peer list also public, anyone could name a real
  peer and revoke any node. Revocations now carry an EIP-712 signature from the
  issuing node's key and expire after an hour so one cannot be replayed.
- **Egress control** (`security/xcpsec/egress.py`). The peer-record fetch
  accepted a caller-supplied URL with TLS verification disabled — server-side
  request forgery reaching internal services, with the error echoed back as an
  oracle. Validation now happens on the **resolved address**, redirects are
  refused, responses are capped, and errors are generic.
- **Topology redacted** behind the admin token, consistent with a privacy design
  that already keeps counterparties out of what it publishes.
- **Federation gets its own rate budget.** Metering it under the anonymous
  bucket — sized for hostile traffic at roughly four calls a minute — would have
  made a real federation throttle itself, since peering is unauthenticated by
  necessity.

### Core protocol

- **Clients** in Python, Go, Java and the browser, sharing one interface, so any
  client works against any gateway.
- **Gateway** — the trust boundary. Verifies the caller, gates every action
  against a signed mandate, and routes to upstream MCP servers. Holds no keys and
  no funds: a verifier and router, never a custodian.
- **MCP server** — an XCP-aware reference server that trusts only
  gateway-verified identity.
- **Verifier** — real Merkle inclusion, EIP-712 recovery and scope coverage,
  running either in memory or against an on-chain registry.
- **ERC-8004x Session Registry** — Solidity contract plus an in-process EVM test
  for the read path.
- **A2T / A2A / T2T** gRPC contract for agent→tool, agent↔agent and tool↔tool
  streams.

### Stateless identity (MCP 2026-07-28)

- Targets the MCP revision that removed protocol sessions. Identity is a
  **per-request credential** bound to one method, one tool, one argument digest,
  one certificate footprint and a seconds-long expiry — replacing a session id
  with something worth far less to steal.
- Authorization is decided from the mandatory `Mcp-Method` and `Mcp-Name`
  headers **without parsing the body**, so it runs at edge speed.
- MRTR flows link multi-round-trip calls into one logical call. Stale headers and
  deprecated methods surface as warnings, not failures.

### Trust Firewall

- **Graded corpus reachability**: caller tier × server trust class
  (`unknown` → `probed` → `attested` → `contracted`) yields an effect, a
  settlement mode, and inherited obligations (sandbox, quarantine, receipt).
- Unvetted servers stay **reachable in observe mode** rather than blocked;
  nothing binding happens against them, and money never moves toward an
  unattested counterparty.

### Trust lattice

- Agent tier × human tier resolves to one **mandate template**: scopes, payment
  rails, session TTL and spend cap.
- Entitlements from an enterprise IdP **narrow and never widen**. The ceiling is
  the weaker leg, with one deliberate exception where a company-backed autonomous
  agent has the company as its principal.

### Receipts and settlement

- **Proof-of-delivery**: a task commitment, a tamper-evident call chain, and an
  EIP-712 signed receipt.
- An escrow state machine that releases only on verified evidence or an arbiter
  ruling. Auto-accept is off by default.
- `xcp receipt <bundle>` verifies an evidence bundle offline.

### Federation

- A web of independently-operated nodes with **no central authority**. A node
  proves itself with a domain and a TLS certificate published at
  `/.well-known/xcp-node.json`; peers verify it locally, consulting no third
  party.
- Transitive trust **decays per hop and is capped**, so a compromised node cannot
  launder full trust.
- Revocation spreads by gossip from trusted peers only, backstopped by
  seconds-long credential TTLs. Chain anchoring is optional and off by default.
  Nodes may disagree; no consensus is required.

### Open extension points

- Two ungated registries: any **MCP connection** and any **foundational
  inference model**. No allowlist, no vendor keys, no approval step — validation
  is the only gate, and provider additions are explicitly exempt from maintainer
  review.
- Six tool-call styles normalise to one `(tool, arguments)` shape, so adding a
  model requires no core change.

### Discovery

- Generates an ARD `ai-catalog.json` and an MCP Registry manifest from one
  config, with representative queries derived from the live tool surface.

### Security

- Optional `xcpsec` library: hardened mTLS with certificate pinning, an argument
  firewall, an execution sandbox with resource limits and network isolation,
  supply-chain manifest pinning, and prompt-injection content boundaries.

### Self-serve

- `xcp` CLI: `init`, `doctor`, `tier`, `certs`, `up`, `publish`, `verify`,
  `receipt`.
- Docker Compose and a Helm chart with safe defaults; docs site published to
  GitHub Pages.

### Notes

- XCP and the ERC-8004x Session Registry are **draft proposals originated in this
  project**. MCP, A2A, ERC-8004, ARD and the OWASP taxonomies are independent
  work by others.
- ARD support targets a draft specification and will change when it stabilises.
- This code has **not** had an independent security audit.
