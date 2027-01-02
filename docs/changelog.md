# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/). Until 1.0, minor versions
may break.

## [Unreleased]

## [0.7.4] — 2027-01-02

### Added

- The directory's page and its `/llms.txt` link to the documentation site.

### Changed

- The public gateways and the marketplace listings are run and published by the "Safe Agentic Internet
  Federation". The terms, the privacy notice and the plugins said "Foundation".
- A release tag also publishes the GitHub release, with its part of this file. The docs site shows
  the latest release, so it stayed on an old version until someone published one by hand.

## [0.7.3] — 2027-01-02

### Added

- The directory's page has a logo in the browser's tab.

## [0.7.2] — 2027-01-02

### Changed

- The directory's table of integrations puts the healthy ones first, in green, the one with the most
  tools at the top. Then come those that answer without a sign-in, in amber, and those not available,
  in red. Agents report how many tools they were offered. Update the directory before the agents.

### Fixed

- A key that a vendor turns away no longer makes the vendor look down. The agent asks again without
  a key, and an integration that answers shows as reachable. Linear's tool is called by its new name.

## [0.7.1] — 2027-01-02

### Changed

- The directory's table of integrations shows availability as a percentage alone, and the typical
  time. The number of checks and the slowest times are still in `/v1/checks`.
- The agents that check the integrations can do so every 3 minutes. It was 5 at most.

## [0.7.0] — 2027-01-01

Agents can connect from where they already are, and the files are ready for the marketplaces.

### Added

- **`npx @agi-gateway/xcp mcp`** lets any agent that starts local programs use a gateway. It shows
  the certificate that most MCP clients can't, joins by itself and again each day, and passes on
  refusals in words. [Connect your agent](https://github.com/AGI-Gateway/XCP/blob/main/docs/connect.md)
- **A plugin, XCP Gateways**, for Claude, ChatGPT, GitHub Copilot, Cursor, Grok Bot, Antigravity and
  Gemini CLI, with the directory at xcp.one and a skill. This repository is a marketplace for it.
- **What each marketplace asks for**, written from one file, with the answers, test cases and steps.
  Nothing is listed by itself. [Marketplaces](https://github.com/AGI-Gateway/XCP/blob/main/marketplaces/README.md)
- `XCP_DIRECTORY_PROOFS` shows the tokens by which a marketplace sees who runs a directory.
- [Terms of use](https://github.com/AGI-Gateway/XCP/blob/main/docs/terms.md) for the public gateways and xcp.one.
- **A privacy notice for the public gateways and xcp.one**: what they keep, for how long, who gets
  it and how to object. [Notice](https://github.com/AGI-Gateway/XCP/blob/main/docs/privacy-notice.md)
- `XCP_PRIVACY_NOTICE`, the address of an operator's own notice. A gateway gives it in `/health`
  and to whoever joins, `xcp join` prints it, and a directory links to it.
- **Eleven more integrations on the public gateways**: Airtable, Asana, AWS, Cloudflare, Dropbox,
  Figma, Google Drive, Linear, Sentry, Slack and Square. `xcp gateway` offers the same sixteen.
- **Synthetic checks of the integrations** on a directory: state, availability and response
  time, from agents that its operator runs. `/v1/checks` and `XCP_DIRECTORY_CHECKERS`.
  [Directory](https://github.com/AGI-Gateway/XCP/blob/main/directory/README.md)
- **`deploy/agentcore`**: those agents, seventeen of them, on Amazon Bedrock AgentCore Runtime.
  [Agents](https://github.com/AGI-Gateway/XCP/blob/main/deploy/agentcore/README.md)
- A key can go to a vendor as `Basic` or `Sentry-Bearer`, for those that want that. Put the
  word in front of the key.

### Changed

- **The curated catalog has addresses from each vendor's own documentation**, checked on 1
  January 2027. Five vendors have a different one for each customer, and it says so.
- Listing the tools of all servers without a key no longer asks servers that need one. The list
  says which those are.
- The directory's `add_gateway` tool is marked as destructive, so that clients ask a person first.
  The entry is public at once.
- **`xcp join` with a directory's forwarding name says which address to use.** It said only
  "said no (307)".
- The directory says that a new name needs a few minutes for its certificate, and says plainly when
  no gateway answers at an address. `/llms.txt` lists the live gateways.
- `www.` and the directory's domain gets a certificate too, on AWS with `give-names`.

### Fixed

- **A gateway stops counting and using a peer that has gone.** It kept one until a restart, and could
  send it calls. Peers are checked again every few minutes: one not found for an hour is set aside,
  is back as soon as it answers, and is forgotten after seven days.

## [0.6.0] — 2027-01-01

One command runs a public gateway, and the public directory speaks to agents.

### Added

- **`xcp gateway`**, in the Python package and as `npx @agi-gateway/xcp gateway`. It starts a
  production gateway from a domain and its certificate, keeps the gateway's identity, and can
  list it in a public directory. The npm command runs the container image and needs Docker.
- **The directory explains itself.** The page says how to use and run a gateway. The same is at
  `/index.md` and `/llms.txt`, and the API is described in `/openapi.json`,
  `/.well-known/api-catalog` and `/.well-known/ai-catalog.json`.
- **An open MCP server in the directory**, at `/mcp`. It finds gateways, says how to use and run
  one, and adds one.
- **A name for each gateway that joins**, with `XCP_DIRECTORY_DOMAIN`: `gw.acme.example` is also
  `gw-acme-example.<directory>`, which forwards to it while it passes its checks.
  [Directory](https://github.com/AGI-Gateway/XCP/blob/main/directory/README.md)
- A daily check of the public gateways at xcp.one, from GitHub Actions.
- **The Safe Agentic Internet Federation** has a page, with the gateways at
  [xcp.one](https://xcp.one/) and their state as the directory sees it.
  [Federation](https://github.com/AGI-Gateway/XCP/blob/main/docs/federation.md)

### Changed

- **A caller the vendor turns away is told what to send.** It saw only "answered 401" or an
  empty list. A list of several servers' tools names the ones missing in `xcp/unread`.

### Fixed

- **Closing a session ends it.** The Python gateway answered `closed: true` and went on
  honouring the session, and so did the Node gateway when called by our own clients. The next
  call is now refused until the agent opens another. A caller with no session gets a 401.
  The Node gateway reads `XCP-Agent-Identity` here, and no longer a footprint in the body.
- A gateway with an open door no longer warns that every call will be in Hell.

## [0.5.0] — 2027-01-01

A gateway can be public for real: anyone may come in, and how far depends on what they prove.

### Added

- **An open door, for gateways anyone may use** (`XCP_OPEN_DOOR`, `xcp join`). The gateway
  signs a certificate for a day for whoever asks, and it opens Hell only.
- **Hearth without the operator's approval.** An agent proves a domain with a key it publishes
  (Web Bot Auth), or signs in with a listed OpenID Connect provider, and states its purpose.
  `xcp identity` makes the key. [Guide](https://github.com/AGI-Gateway/XCP/blob/main/docs/open-door.md)
- `/admin/door/bar` shuts the door to a domain, a provider or one account.

### Fixed

- **The AWS gateway could not start.** Its script did not say what vouches for agents.
- **AWS refused to create any node:** the backup policy's description had the domain's dots in it.
  A failed create no longer leaves a log group that blocks the next one.

## [0.4.0] — 2027-01-01

Gateways on public servers that find each other, and a list that anyone running one can join.
It includes everything in 0.3.1, which was not published. **Upgrade if your gateway has peers:**
a node you revoked could get back in.

### Added

- **A public directory of gateways** (`ROLE=directory`): a page and JSON, checked from outside
  every two minutes, where anyone can add a gateway that proves its identity. Listed is not
  endorsed, and nothing depends on it. [Directory](https://github.com/AGI-Gateway/XCP/blob/main/directory/README.md)
- **Seed peers** with `XCP_SEED_PEERS`. Gateways find and verify each other at startup and keep
  checking. Until now a restart forgot every peer.
- **Sign-in to vendors' own MCP servers** with `XCP_UPSTREAM_AUTH`. A caller's key could only
  travel as `XCP-Upstream-Credential`, which a vendor such as GitHub or Notion does not read.
- **AWS deployment** of gateways and a directory with CloudFormation.
  [Guide](https://github.com/AGI-Gateway/XCP/blob/main/deploy/aws/README.md)

### Fixed

- **A revoked node could undo its revocation** by introducing itself again. It is now refused.
- **A renewed certificate had the same number as the old one**, and the old one was not
  published for the changeover. Set `XCP_NODE_BINDINGS` to keep the count. The footprint is
  worked out from `XCP_TLS_CERT`, so a renewal cannot leave it behind.
- A peer's node record is cut off at 256 KB while it is read, not after.

## [0.3.1] — 2026-12-30

A better catalog. The gateways, the protocol and the SDKs are unchanged: the npm package and
the Go module differ from 0.3.0 in their version only.

### Added

- **A third Internet-Draft: addresses for running agents** that show who answers for them. A fixed
  number of bits is used again in each epoch, so there is no end to them. With a reference and
  tests. For IPv6 as it is, and for the proposed IPv8. [Drafts](https://github.com/AGI-Gateway/XCP/blob/main/rfc/README.md)
- **Sixteen new catalog categories**, 35 in all, among them health, education, government and law,
  networking, business operations, and tools for MCP itself. [Connectors](https://github.com/AGI-Gateway/XCP/blob/main/connectors/README.md)
- `scripts/classify-catalog.py` puts entries in their category and writes the tables in the docs.
  A test fails when either is out of date.
- `xcp catalog --categories` counts wrappable APIs on their own.

### Changed

- **`other` went from 1,591 catalog entries to 68.** `iot-hardware` is now `iot-industry`, and
  still answers to its old name. Travel has left `location-weather` for `travel-transport`.
- **`xcp catalog --reach` holds more servers at Hearth.** Besides money, cloud and security, it
  now keeps business systems, networks, machine control, health, public records, and servers
  with no category out of reach of penitent agents. `--open-sensitive` still opens them. A
  list you have already written does not change.

### Fixed

- **Categories were matched inside other words.** "ide" matched "provide" and "git" matched
  "digital", so 731 servers stood in `dev-tools` for that reason alone. More than half of all
  entries have moved. A category was never a sign of trust, and no server's trust changed.
- **`xcp catalog` and `xcp wrap` crashed after a plain `pip install`**, for want of PyYAML. The
  curated services now come as JSON too. The release tries the catalog from the package it is
  about to publish. `xcp wrap` still needs PyYAML for a spec that is in YAML, and says so.
- `xcp catalog --category X --kind installable` listed curated services, which are routable.

## [0.3.0] — 2026-12-30

The protocol and the SDKs are unchanged. SDK 0.2.2 and gateway 0.3.0 work together.

### Added

- **Calls over QUIC** (HTTP/3) to the compiled gateway, with `XCP_QUIC_PORT`. Off by default.
  For agents on poor networks: the slowest calls take 25–60% less time, and a change
  of network does not interrupt them. In a data centre there is no gain. [Guide](https://github.com/AGI-Gateway/XCP/blob/main/docs/quic.md)
- **Safeguards that come with it:** no early data, a client certificate for every connection,
  an address that has to answer first, each call counted as a connection, and an end to
  connections that keep dropping calls.
- **The Internet-Draft says how XCP runs over QUIC** (Section 9.2), with a reference and tests
  that attack it. No new version of QUIC is needed.
- `sudo make bench-quic` compares the two on networks with delay and loss.
- The compiled gateway reports `xcp_fast_connections`.

### Changed

- Both Internet-Drafts forbid early data, and cite RFC 9846, which has replaced RFC 8446.
- The Python gateway refuses to start with `XCP_QUIC_PORT`, which it cannot do.
- The container image no longer holds the sources of the compiled gateway, only the program and
  the licences of the libraries in it.
- The release starts the compiled gateway from the published image and calls it over TCP and QUIC.
  Before, it started the other three roles only.

### Fixed

- `python tests/test_fastpath.py` without Go says that it was skipped, and does not fail.

## [0.2.2] — 2026-12-28

No change to the gateway or the protocol.

### Changed

- New npm versions are staged by the release workflow and wait for a maintainer's approval on
  npm. The workflow can no longer publish one by itself.

### Fixed

- The release workflow installs Redis, which its tests need. Without it 0.2.1 was tagged and
  never published.

## [0.2.0] — 2026-12-28

### Added

- **A compiled gateway** (`ROLE=fast`), in Go. About 7 times the calls per second of the Python
  one on one core, on every core it is given, and several share the agents between them. It
  refuses to start with settings it cannot enforce. [Guide](https://github.com/AGI-Gateway/XCP/blob/main/docs/compiled-gateway.md)
- **Ordinary MCP** at `/mcp` and `/mcp/{server}`, for clients and servers of the 2026-07-28
  revision and the older ones.
- **Post-quantum signatures, TLS and sealed credentials**, each together with the classical
  scheme. `XCP_PQ=require` refuses anything less. [Guide](https://github.com/AGI-Gateway/XCP/blob/main/docs/post-quantum.md)
- **Purposes and the three tiers** Hell, Hearth and Heaven, and Heaven's proof on every call
  with Entra or another OAuth provider. [Purpose](https://github.com/AGI-Gateway/XCP/blob/main/docs/purpose.md), [Heaven](https://github.com/AGI-Gateway/XCP/blob/main/docs/heaven.md)
- **Brakes:** approval of one exact call, running budgets, safe retries and a loop breaker.
  [Guide](https://github.com/AGI-Gateway/XCP/blob/main/docs/brakes.md)
- **A tamper-evident journal** with one trace per workflow, alerts, and export to a security
  tool. [Guide](https://github.com/AGI-Gateway/XCP/blob/main/docs/tracing.md)
- **Approved tools** (`XCP_TOOL_PINS`), and one production template with every control on.
  [Guide](https://github.com/AGI-Gateway/XCP/blob/main/docs/production.md)
- **Several gateways as one** through `XCP_SHARED_STATE`. [Guide](https://github.com/AGI-Gateway/XCP/blob/main/docs/scaling.md)
- **Private federation:** declared address ranges, your own CA, clusters by signed charter, a
  node record that does not publish your topology, delegation between datacentres, data
  residency, and one gateway that holds a vendor's credential for the rest.
  [Runbook](https://github.com/AGI-Gateway/XCP/blob/main/docs/runbook.md)
- **Signed statements:** the other node signs what became of a delegated task or a relayed call.
- **Registrars:** a certificate authority or an identity provider can vouch for agents. No chain
  is needed.
- `XCP_SEALED_CREDENTIALS_ONLY` and `XCP_REQUIRE_RETRY_KEY`. Both are off by default.
- Two Internet-Drafts, and a codec with test vectors for the second. [rfc/](https://github.com/AGI-Gateway/XCP/blob/main/rfc/README.md)

### Changed

- **XCP stands for eXtended Control Protocol.** Settings, headers, packages, signed messages and
  `xcp` commands keep their names.
- **A mandate must be signed** by a delegator the operator lists in `XCP_MANDATE_SIGNERS`, and
  must name its agent. Sign older ones again.
- **Policy applies to every path that acts:** calls, relayed calls, delegations and tool chains.
  A `[costly]` rule needs a person's approval unless it names an `undo`.
- **Delegation tickets and request credentials work once.**
- **The production profile requires** `XCP_JOURNAL`, `XCP_MANDATE_SIGNERS`, and `XCP_BRAKES_DB`
  with a policy.
- **Administrative endpoints need `XCP_ADMIN_TOKEN`**, on the gateway and the verifier.
- **The libraries need to be told whose key is whose:**

  | Call | Now needs |
  |---|---|
  | `trustfirewall.verify` | `expected_signer=` |
  | `TrustFirewall.decide` | `trust_agent(…)` first, and `peer_footprint=` |
  | `verify_chain` | `keys={"sponsor": …}` |
  | `open_escrow` | `payee_address=` and `payer_address=`; the payer signs with `accept_receipt` |

- **Wrappers made with `xcp wrap` must be generated again.**

### Security

- Without a policy, or without the signature library, the answer is no.
- Peers are reached at the address that was checked, whatever their name says a moment later.
- Request bodies, slow requests, open connections and calls in flight are capped.
- A revocation survives restarts and every spelling of the footprint.
- Errors do not name internal hosts to callers.
- The JavaScript client does not repeat a tool call whose answer was lost.

## [0.1.0] — 2026-10-11

First signed release: the Python gateway, verifier and server, the trust lattice, the Trust
Firewall and receipts libraries, federation between nodes, the conformance suite, the Node
gateways, the connector catalogue, the `xcp` command and the SDK contract.
