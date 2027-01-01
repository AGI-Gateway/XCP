"""
ops.config — every setting, in one place, with the dangerous ones marked.

Configuration was spread across nine modules and two thirds of it was
undocumented, including settings that turn security controls off. An operator
cannot make a safe decision about a variable they do not know exists.

This registry is the single source of truth. A test fails if the code reads an
environment variable that is not declared here, so the table cannot drift again.

    xcp config            # the reference
    xcp config --unsafe   # only the settings that weaken a control
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional


class Role(str, Enum):
    GATEWAY = "gateway"
    SERVER = "server"
    VERIFIER = "verifier"
    NODE = "node"            # federation identity
    WRAPPER = "wrapper"      # generated API wrappers
    TELEMETRY = "telemetry"
    DIRECTORY = "directory"  # the public list of gateways
    TOOLING = "tooling"      # scripts and CLI, not the running service


@dataclass(frozen=True)
class Setting:
    name: str
    role: Role
    default: str
    description: str
    #: True when setting this WEAKENS a control. These are the ones an operator
    #: needs to find deliberately rather than stumble onto.
    unsafe: bool = False
    secret: bool = False
    required: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "role": self.role.value,
                "default": self.default, "description": self.description,
                "unsafe": self.unsafe, "secret": self.secret,
                "required": self.required}


R = Role

SETTINGS: tuple[Setting, ...] = (
    # ── gateway ──
    Setting("XCP_POSTURE", R.GATEWAY, "enforce",
            "enforce | observe. Observe logs decisions without blocking them — "
            "for onboarding an endpoint you have not vetted, never a steady "
            "state.", unsafe=True),
    Setting("XCP_GATEWAY_ID", R.GATEWAY, "gw-local",
            "Identifier stamped on audit records and forwarded downstream as "
            "XCP-Verified-By."),
    Setting("XCP_UPSTREAMS", R.GATEWAY, "{}",
            'JSON map of name to MCP url, e.g. {"research":"https://.../mcp"}. '
            "Empty means every a2t call 404s.", required=True),
    Setting("XCP_UPSTREAM_AUTH", R.GATEWAY, "",
            'How a server wants the caller\'s own credential, e.g. {"github":"bearer"}. '
            "`bearer` sends it as Authorization: Bearer, which vendors' own MCP servers "
            "read, instead of XCP-Upstream-Credential. Only over TLS, and not together "
            "with sealed credentials or XCP_UPSTREAM_RELAY_CREDENTIAL."),
    Setting("XCP_VERIFY_URL", R.GATEWAY, "",
            "External verifier. Unset uses in-memory bindings, which is fine "
            "for one node and insufficient for a federation."),
    Setting("XCP_CACHE_TTL", R.GATEWAY, "30",
            "Seconds to cache a verification result. Longer means a revocation "
            "takes longer to bite."),
    Setting("XCP_SECURITY", R.GATEWAY, "0",
            "Enable the xcpsec argument firewall. The gateway REFUSES TO START "
            "if this is 1 and xcpsec is unavailable, rather than running with a "
            "control you asked for silently absent."),
    Setting("XCP_REGISTRAR", R.GATEWAY, "",
            "What vouches for an agent when a session opens: none | mtls | "
            "oidc | chain. Each justifies a different maximum agent tier — "
            "none A0 (self-asserted, development only), mtls and oidc A1 (your "
            "own CA or IdP issued it), chain A2 (a registry a peer who does "
            "not trust you can check). Empty infers chain when XCP_VERIFY_URL "
            "is set and none otherwise. The production profile refuses 'none'."),
    Setting("XCP_OPEN_DOOR", R.GATEWAY, "",
            "Directory for the gateway's own authority. Setting it lets anyone in: "
            "POST /v1/enrol, or `xcp join`, gives a certificate for a day with no "
            "approval. Its holder stands in Hell at tier A0, reaches only what "
            "XCP_REACH places in Hell, and is metered by address. Needs XCP_TLS_CERT."),
    Setting("XCP_IDENTITY_PROVIDERS", R.GATEWAY, "",
            'JSON of OpenID Connect issuers whose sign-ins the open door takes as proof of '
            'who an agent is, each with the audience its tokens must name: '
            '{"https://*.okta.com": "api://xcp"}. An empty audience is this gateway\'s own '
            "address. Proof by a domain's published key needs no setting."),
    Setting("XCP_IDENTITY_CA_BUNDLE", R.GATEWAY, "",
            "Trust these authorities, in place of the public ones, for the sites that "
            "agents' identities are checked at. For a private network."),
    Setting("XCP_REGISTRAR_CEILING", R.GATEWAY, "",
            "Override the maximum agent tier this node's registrar justifies, "
            "e.g. A2. Raising it above the registrar's default is permitted "
            "and PUBLISHED in the node record, because a node asserting A2 on "
            "the strength of its own CA is making a claim its peers are "
            "entitled to discount. Lowering it needs no announcement.",
            unsafe=True),
    Setting("XCP_OIDC_ISSUER", R.GATEWAY, "",
            "Issuer URL for the oidc registrar. Required when XCP_REGISTRAR="
            "oidc; without it nothing would actually be checked. Use "
            "XCP_ENTRA_TENANT instead for Microsoft Entra ID."),
    Setting("XCP_ENTRA_TENANT", R.GATEWAY, "",
            "Microsoft Entra tenant id (a GUID). Sets the issuer and signing "
            "keys. Tokens must be mTLS proof-of-possession tokens; ordinary "
            "Entra bearer tokens are refused."),
    Setting("XCP_OAUTH_AUDIENCE", R.GATEWAY, "",
            "The audience a token must name: this gateway's own app id. Setting "
            "it turns on certificate-bound OAuth, which Heaven requires."),
    Setting("XCP_OAUTH_JWKS", R.GATEWAY, "",
            "The issuer's signing keys: an https URL, or a file for a node with "
            "no outside access. Not needed with XCP_ENTRA_TENANT."),
    Setting("XCP_OAUTH_HEAVEN_ROLE", R.GATEWAY, "XCP.Heaven",
            "App role or scope a token must carry for its caller to stand in "
            "Heaven. The judges' unanimous vote is still needed."),
    Setting("XCP_TLS_CERT", R.GATEWAY, "",
            "Server certificate. Set, entrypoint.sh terminates TLS 1.3 in the "
            "gateway and checks every caller's footprint against its actual "
            "certificate. Unset, a footprint is only what the caller claims and "
            "Heaven is closed."),
    Setting("XCP_TLS_KEY", R.GATEWAY, "",
            "Path to the private key for XCP_TLS_CERT."),
    Setting("XCP_CLIENT_CA_BUNDLE", R.GATEWAY, "",
            "CA bundle that must have signed an agent's client certificate for "
            "the mtls registrar. Distinct from XCP_PEER_CA_BUNDLE, which "
            "anchors PEER NODES rather than agents; a deployment may well use "
            "one CA for both, and should have to say so."),
    Setting("XCP_ENGINE", R.GATEWAY, "0",
            "Enable the self-hosted decision engine: a local classifier that "
            "estimates a request's complexity and risk so cheap requests can "
            "take a cheap route. Advisory ONLY — it cannot change whether a "
            "request is permitted, in either direction, and a refusal never "
            "cites it. Unlike XCP_SECURITY the gateway does NOT refuse to "
            "start when this is 1 and the engine is unavailable, because an "
            "absent optimisation is not an absent control: it degrades to "
            "silence and the node takes the route it would have taken anyway."),
    Setting("XCP_ENGINE_FASTTEXT", R.GATEWAY, "",
            "Path to a fastText model for the engine's linear tier. Absent, "
            "that tier abstains; see `xcp engine --diagnose`."),
    Setting("XCP_ENGINE_SETFIT", R.GATEWAY, "",
            "Path to a SetFit model for the engine's semantic tier. At ~25ms "
            "it exceeds the default classification budget, so it also needs "
            "XCP_ENGINE_BUDGET_MICROS raised deliberately."),
    Setting("XCP_ENGINE_BUDGET_MICROS", R.GATEWAY, "2000",
            "Per-request classification budget. A tier whose typical cost "
            "exceeds what remains is skipped rather than attempted, because a "
            "classifier that adds latency has failed at its own job."),
    Setting("XCP_ADMIN_TOKEN", R.GATEWAY, "",
            "Bearer token for /admin/* and the full peer list. When unset the "
            "administrative endpoints are DISABLED rather than open — an admin "
            "surface that defaults to open is worse than one that does not "
            "exist. Compared in constant time.", secret=True),
    Setting("XCP_ALLOW_INSECURE_PEERS", R.NODE, "0",
            "Permit peering over plain HTTP and to ANY private or loopback "
            "address. This disables the SSRF guard on the peer-record fetch "
            "and is for local development only; on a reachable node it lets a "
            "caller make the gateway fetch internal services. The production "
            "profile refuses to start with it set. For a private federation "
            "use XCP_PRIVATE_PEER_CIDRS, which is the scoped half of this and "
            "does not waive TLS.", unsafe=True),
    Setting("XCP_PRIVATE_PEER_CIDRS", R.NODE, "",
            "Comma-separated internal ranges that may hold federation peers, "
            'e.g. "10.40.0.0/16,fd00:dc1::/48". Without this a peer on a '
            "private address is unreachable, which made a private federation "
            "across datacentres impossible to run under the production "
            "profile. Narrower than XCP_ALLOW_INSECURE_PEERS in two ways: a "
            "host that resolves outside every declared range is still refused, "
            "and loopback, link-local and cloud-metadata addresses stay "
            "refused even when a declaration contains them. TLS is still "
            "required. Declarations broader than /8 (IPv4) or /7 (IPv6) are "
            "refused as a disguised bypass, and a malformed entry stops the "
            "node starting rather than silently narrowing what you declared.",
            unsafe=True),
    Setting("XCP_CLUSTER_CHARTER", R.NODE, "",
            "Path to the signed cluster charter this node federates under. The "
            "charter commits to the member set with a Merkle root and carries "
            "no roster, so it can be distributed to every node without "
            "publishing who is in the cluster. A closed cluster refuses any "
            "peer whose membership proof does not verify against THIS "
            "charter's root — never against one the peer supplied. Unset means "
            "no cluster, and peering is bilateral. A charter that does not "
            "verify stops the node: starting without it would leave a closed "
            "cluster accepting any peer, which is what it exists to prevent."),
    Setting("XCP_CLUSTER_MEMBERSHIP", R.NODE, "",
            "Path to THIS node's own membership proof, issued by the cluster "
            "authority. Published in the node record so peers can verify this "
            "node against their own charter. The node refuses to start if the "
            "proof does not verify, or if it is a proof for a different node — "
            "which catches a membership file copied from another datacentre."),
    Setting("XCP_CLUSTER_AUTHORITY", R.NODE, "",
            "Address of the key allowed to sign this cluster's charters. "
            "Without it a node accepts any correctly-signed charter naming its "
            "cluster id, so anyone could mint one. Set it on every node."),
    Setting("XCP_CLUSTER_MIN_EPOCH", R.NODE, "0",
            "Refuse a charter below this epoch. Raising the epoch is how a "
            "member removal takes effect, so an operator pinning the floor "
            "stops a rolled-back charter file re-admitting a node that was "
            "removed. Set it to the epoch you currently expect."),
    Setting("XCP_A2A_ACCEPT", R.GATEWAY, "0",
            "Accept delegated tasks from peer gateways at /v1/a2a/accept. OFF "
            "by default: a node that accepts them is executing work on another "
            "datacentre's say-so, which an operator should decide deliberately "
            "rather than inherit from an upgrade. A ticket is still only "
            "admitted from a verified peer, in this node's cluster, naming "
            "this node, within its expiry, for the exact task committed to."),
    Setting("XCP_A2A_TIER_CEILING", R.GATEWAY, "A2xH2",
            "The most authority a cross-boundary delegation may carry HERE, "
            "whatever the originating gateway asserted. The asserted tier is "
            "narrowed leg by leg against this, so authority can only shrink at "
            "a boundary. The default is the top of the lattice, meaning "
            "'whatever the origin verified'; an operator who wants delegated "
            "work capped lower sets e.g. A1xH1. The gateway refuses to start "
            "on a value it cannot parse, because a ceiling nobody can read is "
            "a ceiling that does not apply."),
    Setting("XCP_A2A_MAX_HOPS", R.GATEWAY, "3",
            "How many boundaries one delegation may cross. Matches the "
            "federation's transitive-trust cap, for the same reason: beyond it "
            "nobody in the chain can reason about what they are part of. The "
            "originator sets the budget in the ticket and no hop can raise it."),
    Setting("XCP_NODE_SITE", R.NODE, "",
            "This node's datacentre, region or zone — an opaque label you "
            "choose, e.g. 'dc1-dublin' or 'eu-west-1'. Peers prefer local "
            "routes over crossing a site boundary and apply their own "
            "residency rules against it. Unset means this node has no "
            "locality, so every peer is equally near and nothing is "
            "preferred. Published in the node record (a peer cannot observe "
            "it) and withheld from the reduced one."),
    Setting("XCP_TOOL_RELAY", R.GATEWAY, "0",
            "Serve tool calls on a peer's behalf at /v1/tool/relay. OFF by "
            "default: relaying spends THIS node's vendor credential on another "
            "datacentre's say-so. A relayed call is admitted exactly as a "
            "cross-boundary delegation is — verified peer, this node's "
            "cluster, naming this node, within expiry, for the exact call "
            "committed to — and runs at the tier narrowed under this node's "
            "ceiling. Enabling it also advertises this node's upstream server "
            "names to peers."),
    Setting("XCP_TOOL_FALLBACK", R.GATEWAY, "0",
            "Ask a peer for a tool this node cannot reach. OFF by default: a "
            "call leaving for another datacentre is a different data path than "
            "the one configured in XCP_UPSTREAMS, and the operator should "
            "choose it. With it on, an unknown server is routed to a peer that "
            "advertises it, preferring the nearest site and refusing any site "
            "XCP_RESIDENCY_SITES does not permit."),
    Setting("XCP_RESIDENCY_SITES", R.GATEWAY, "",
            "Comma-separated sites where a relayed tool call's data may be "
            "processed, e.g. 'eu-west-1,eu-central-1'. When set, a peer "
            "outside is INADMISSIBLE rather than merely expensive — a "
            "jurisdiction is not a quantity you can be compensated for "
            "crossing. A peer that declares no site fails this: not knowing "
            "where a peer is is not the same as it being somewhere permitted. "
            "Empty means no residency constraint."),
    Setting("XCP_UPSTREAM_RELAY_CREDENTIAL", R.GATEWAY, "",
            "The credential this node presents upstream when serving a relayed "
            "call. It belongs to THIS node — the asking datacentre never holds "
            "or sees it, which is the reason to centralise egress at all. "
            "Prefer a vault:// reference.", secret=True),
    Setting("XCP_NODE_RECORD_PUBLIC", R.NODE, "0",
            "Serve the FULL node record to anyone, even in a closed cluster. A "
            "closed cluster gates its record by default — publishing the "
            "topology of a federation only members may join is incoherent, and "
            "gating also means a removed member loses discovery and not just "
            "peering. Set this for a node that must stay publicly "
            "discoverable: a public-facing gateway inside a private "
            "organisation, or one under external monitoring. It publishes this "
            "node's id, gateway URL, operator and seed peers.", unsafe=True),
    Setting("XCP_CLUSTER_AUTHORITY_KEY", R.TOOLING, "",
            "The cluster authority's signing key, read by "
            "scripts/cluster-charter.py. Belongs on the authority's machine "
            "only, never on a node: a node needs the address, not the key. "
            "UNRECOVERABLE if lost — every node is configured with the "
            "matching address and would need reconfiguring.", secret=True),
    Setting("XCP_PEER_CA_BUNDLE", R.NODE, "",
            "PEM bundle of the certificate authorities that sign THIS "
            "federation's peers. When set it REPLACES the public trust store "
            "for peer-record fetches and certificate-footprint retrieval — and "
            "for those only, so upstream tool calls keep public trust. Needed "
            "for a private federation using an internal CA: chain validation "
            "ran against the system store and failed before the footprint "
            "binding was reached. A mixed deployment concatenates the public "
            "roots it needs into the same file, which keeps the trust decision "
            "in one auditable place. An unreadable or empty bundle stops the "
            "node starting; falling back to the public store would leave the "
            "operator believing peers are verified against their own CA."),

    Setting("XCP_MANDATE_SIGNERS", R.GATEWAY, "",
            "Comma-separated addresses that may sign mandates. Set it on the "
            "gateway, and on the verifier if you run one. Unset, agents can write "
            "their own mandates, which the production profile refuses unless "
            "XCP_VERIFY_URL is set."),
    Setting("XCP_MANDATE_KEY", R.TOOLING, "",
            "Private key `python -m protocol.mandate sign` uses. Belongs with the "
            "delegator, never on the gateway or the agent.", secret=True),
    Setting("XCP_POLICY", R.GATEWAY, "",
            "Path to a policy document. When set, every governed call is "
            "evaluated against it and the gateway REFUSES TO START if the "
            "document cannot be loaded — a policy you asked for and did not get "
            "is a control you believe you have.", ),
    Setting("XCP_PQ", R.GATEWAY, "prefer",
            "Post-quantum cryptography. `prefer` uses it wherever both sides can. "
            "`require` refuses TLS connections agreed with a curve alone, in and out, "
            "and signatures without an ML-DSA half, and does not start where it cannot. "
            "Every role reads it. `python -m protocol.pq` shows where you stand."),
    Setting("XCP_APPROVERS", R.GATEWAY, "",
            "Comma-separated addresses of the people who may approve calls that "
            "policy holds for a person. Unset, those calls stay refused."),
    Setting("XCP_APPROVER_KEY", R.TOOLING, "",
            "Private key `python -m trust.brakes sign` uses. Belongs with one "
            "approver, never on the gateway or the agent.", secret=True),
    Setting("XCP_BRAKES_DB", R.GATEWAY, "",
            "SQLite file for spending totals, approvals and retry answers. Unset, "
            "a restart forgets them; the production profile requires it with "
            "XCP_POLICY. It holds call arguments and tool answers, so protect it."),
    Setting("XCP_SHARED_STATE", R.GATEWAY, "",
            "Redis address (rediss://…) that lets several gateways count as one: "
            "retries, budgets, approvals, rate and concurrency limits, sessions, "
            "revocations and standing. Set it on the verifiers too. Node gateways and "
            "generated wrappers read it as well. Calls stop if it cannot be reached.", secret=True),
    Setting("XCP_SHARED_THREADS", R.GATEWAY, "64",
            "Threads that wait for shared state (XCP_SHARED_STATE) or the verifier "
            "(XCP_VERIFY_URL), so one agent's wait does not hold up the others."),
    Setting("XCP_FAST_THREADS", R.GATEWAY, "0",
            "ROLE=fast: processor cores to use. 0 is all it is given."),
    Setting("XCP_FAST_NODE", R.GATEWAY, "",
            "ROLE=fast, several gateways: which one in XCP_FAST_NODES this is."),
    Setting("XCP_FAST_NODES", R.GATEWAY, "",
            'ROLE=fast: the gateways that share the agents, as {"a": {"url": '
            '"https://a:8080", "footprint": "0x…"}, …}. Each agent is decided for by '
            "one of them, and any of them can be called."),
    Setting("XCP_FAST_RING_RESET", R.GATEWAY, "0",
            "ROLE=fast: 1 starts once after XCP_FAST_NODES changed. Agents that move "
            "begin new budgets and forget their retry keys."),
    Setting("XCP_FAST_JOURNAL_FILE_MB", R.GATEWAY, "256",
            "ROLE=fast: size at which the journal goes on in a new file. A restart reads "
            "the unfinished one in full, and a summary of the others."),
    Setting("XCP_FAST_ANSWER_MB", R.GATEWAY, "256",
            "ROLE=fast: memory for answers given again to a retry. One that no longer "
            "fits is not repeated, and the call is not made again."),
    Setting("XCP_FAST_MAX_KEYS", R.GATEWAY, "5000000",
            "ROLE=fast: retry keys held for their 24 hours. Calls with a new key are "
            "refused when it is full."),
    Setting("XCP_FAST_BINARY", R.GATEWAY, "",
            "ROLE=fast: where the compiled gateway is, if not beside core/fastpath."),
    Setting("XCP_QUIC_PORT", R.GATEWAY, "",
            "ROLE=fast: UDP port on which agents can also call over QUIC (HTTP/3), with "
            "the same certificate and checks as over TCP. Unset, there is none. Early "
            "data (0-RTT) is never accepted. The Python gateway refuses to start with it."),
    Setting("XCP_REPLICA_ID", R.GATEWAY, "",
            "Names one replica in its journal, as GATEWAY_ID/REPLICA_ID. Replicas "
            "share XCP_GATEWAY_ID and keep a journal each."),
    Setting("XCP_HEADER_TIMEOUT", R.GATEWAY, "10",
            "Seconds for a request's headers to arrive before the connection is "
            "closed. Applies to every Python service."),
    Setting("XCP_MAX_CONNECTIONS_PER_ADDRESS", R.GATEWAY, "256",
            "Connections one address (an IPv6 /64 is one) may hold open in each "
            "process. 0 turns it off, for a gateway behind a load balancer that hides "
            "callers' addresses. Off for the server and verifier roles unless set."),
    Setting("XCP_MAX_CONNECTIONS", R.GATEWAY, "1000",
            "Connections each process holds open for everyone together. Applies to "
            "every Python service."),
    Setting("XCP_BODY_TIMEOUT", R.GATEWAY, "30",
            "Seconds for a request's whole body to arrive before it gets a 408. "
            "Applies to every Python service and to generated wrappers."),
    Setting("XCP_JOURNAL", R.GATEWAY, "",
            "File for the tamper-evident record of every decision and call. A call "
            "that cannot be recorded is not made. Required in production. Signed "
            "checkpoints need XCP_NODE_KEY."),
    Setting("XCP_TOOL_RESULTS", R.GATEWAY, "mark",
            "What to do with a tool result that reads like instructions: `mark` "
            "warns the agent beside the result, `withhold` hides the result."),
    Setting("XCP_UPSTREAM_CLIENT", R.GATEWAY, "auto",
            "Library that calls tool servers. `auto` uses aiohttp where it is "
            "installed, which costs a quarter of the processor time. `httpx` uses "
            "httpx."),
    Setting("XCP_MCP_ORIGINS", R.GATEWAY, "",
            "Comma-separated web origins that may use the standard MCP endpoint, "
            "/mcp, from a browser. Unset, a request with an Origin header is refused."),
    Setting("XCP_TOOL_PINS", R.GATEWAY, "",
            "Path to the signed list of approved tools. Set, a tool that is not in "
            "it, or whose live definition differs, is refused. The gateway REFUSES "
            "TO START if the list cannot be trusted."),
    Setting("XCP_TOOL_APPROVERS", R.GATEWAY, "",
            "Comma-separated addresses whose signature approves tools. Required "
            "with XCP_TOOL_PINS. Never an agent's own."),
    Setting("XCP_TOOL_PINS_TTL", R.GATEWAY, "300",
            "Seconds a server's list of tools is trusted before it is read again. "
            "0 reads it before every call."),
    Setting("XCP_TOOL_LIST_TOKEN", R.TOOLING, "",
            "Bearer token `python -m trust.toolpins collect` and `check` send to "
            "the servers.", secret=True),
    Setting("XCP_SIEM_URL", R.TELEMETRY, "",
            "Where the shipper sends the journal: your security tool or a collector. "
            "https, or http to this machine."),
    Setting("XCP_SIEM_TOKEN", R.TELEMETRY, "",
            "Token the shipper sends to XCP_SIEM_URL.", secret=True),
    Setting("XCP_SIEM_FORMAT", R.TELEMETRY, "json",
            "`json` sends arrays of records with a Bearer token. `splunk` sends HTTP "
            "Event Collector events."),
    Setting("XCP_SIEM_CA", R.TELEMETRY, "",
            "CA file for XCP_SIEM_URL when it is signed by your own authority."),
    Setting("XCP_SIEM_STATE", R.TELEMETRY, "",
            "File where the shipper remembers how far it got. Defaults to the "
            "journal's path plus `.shipped`."),
    Setting("XCP_LOOP_LIMIT", R.GATEWAY, "20,60",
            "How many identical calls an agent may make in how many seconds before "
            "the loop breaker pauses it. 0 turns that check off."),
    Setting("XCP_POLICY_APPROVED_DIGEST", R.GATEWAY, "",
            "Digest of the policy an auditor approved. The gateway compares it "
            "against the policy it is actually enforcing and warns on "
            "divergence, which is what gives the policy adjudicative standing "
            "rather than resting on the operator's word."),

    Setting("XCP_PURPOSES", R.GATEWAY, "",
            "Path to a register of signed purpose records. Setting it turns on "
            "the three tiers of standing: a call that serves a purpose signed for "
            "that agent stands in Hearth, anything else in Hell, which reaches "
            "only Hell and is killed on its first conflict. The gateway REFUSES TO START if "
            "the register cannot be loaded."),
    Setting("XCP_JUDGES", R.GATEWAY, "",
            "Comma-separated addresses of at least three judges, none of whom "
            "signs purposes. Two thirds can downgrade or restore a workflow; all "
            "of them are needed to grant Heaven. Unset, nobody can do either."),
    Setting("XCP_JUDGE_KEY", R.TOOLING, "",
            "Private key `python -m trust.standing vote` signs with. Belongs "
            "with one judge, never on the gateway.", secret=True),
    Setting("XCP_STANDING_STATE", R.GATEWAY, "",
            "File that keeps kills, judgments and suspensions across restarts. "
            "Unset, a restart forgets them."),
    Setting("XCP_REACH", R.GATEWAY, "",
            "Path to a JSON file placing tools and agents in hell, hearth or "
            "heaven. A workflow may serve its own tier or any below it. Targets "
            "not listed stand in hearth, so unset, Hell can reach nothing."),
    Setting("XCP_PURPOSE_SIGNERS", R.GATEWAY, "",
            "Comma-separated addresses of the people whose signature makes a "
            "purpose valid. Required with XCP_PURPOSES."),
    Setting("XCP_PURPOSE_KEY", R.TOOLING, "",
            "Private key `python -m trust.purpose sign` uses. Belongs with the "
            "person who sets the purpose, never on the gateway or the agent.",
            secret=True),
    Setting("XCP_PROFILE", R.GATEWAY, "development",
            "development | production. The production profile refuses to start "
            "unless enforce posture, an external verifier, hardening, rate "
            "limiting, an admin token and secure peering are all in place — a "
            "profile that is claimed and not enforced is worse than one never "
            "claimed."),
    Setting("XCP_SEALED_CREDENTIALS_ONLY", R.GATEWAY, "0",
            "1 forwards an XCP-Upstream-Credential only if it is sealed. The gateway "
            "cannot tell whom an ordinary key was issued for; a sealed one opens at one "
            "upstream, whoever it is sent to."),
    Setting("XCP_REQUIRE_RETRY_KEY", R.GATEWAY, "0",
            "1 refuses a call without an Idempotency-Key (status 428), so that no retry "
            "can do it twice. Ordinary MCP clients do not send one."),
    Setting("XCP_MAX_UPSTREAM_CREDENTIAL", R.GATEWAY, "8192",
            "Maximum bytes the gateway will relay in XCP-Upstream-Credential. "
            "The value is never read, logged or stored; this bounds what the "
            "pass-through will carry."),

    # ── abuse controls ──
    Setting("XCP_RATE_LIMIT", R.GATEWAY, "1",
            "Abuse controls. Setting 0 on a node reachable by strangers makes "
            "it an open relay.", unsafe=True),
    Setting("XCP_GLOBAL_RATE", R.GATEWAY, "120000",
            "Node-wide cost units per minute, independent of any caller's tier."),
    Setting("XCP_GLOBAL_CONCURRENCY", R.GATEWAY, "256",
            "Node-wide in-flight request cap."),
    Setting("XCP_LIMIT_FAIL_OPEN", R.GATEWAY, "0",
            "Serve traffic if the limiter itself fails. Turns any limiter bug "
            "into an abuse bypass; only for private deployments behind another "
            "limiter.", unsafe=True),
    # ── server ──
    Setting("REQUIRE_VERIFIED", R.SERVER, "1",
            "Refuse calls that did not arrive through a gateway. Setting 0 lets "
            "anyone reach the tools directly, bypassing every control.",
            unsafe=True),
    Setting("XCP_SERVER_NAME", R.SERVER, "research",
            "Name this server answers to in XCP_UPSTREAMS."),
    # ── verifier / chain ──
    Setting("CHAIN_RPC", R.VERIFIER, "",
            "EVM RPC endpoint. Unset means in-memory verification."),
    Setting("CHAIN_ID", R.VERIFIER, "8453",
            "Chain id bound into EIP-712 domains. A signature is only valid for "
            "the chain it was signed against, so a mismatch here rejects every "
            "mandate with an unhelpful error."),
    Setting("SESSION_REGISTRY", R.VERIFIER, "",
            "Deployed SessionRegistry address. Required with CHAIN_RPC."),
    Setting("SESSION_REGISTRY_ABI", R.VERIFIER, "",
            "Path to an ABI override. Defaults to the generated artifact."),
    # ── node identity / federation ──
    Setting("XCP_NODE_KEY", R.NODE, "",
            "Long-lived node identity key. LOSING THIS IS UNRECOVERABLE: the "
            "node loses its identity and every attestation any peer made about "
            "it. Back it up offline before first use.", secret=True),
    Setting("XCP_NODE_DOMAIN", R.NODE, "",
            "Domain this node claims. Must match where the record is served."),
    Setting("XCP_NODE_URL", R.NODE, "",
            "Public gateway URL published to peers."),
    Setting("XCP_NODE_CERT_FOOTPRINT", R.NODE, "",
            "keccak256(DER(cert)) of the certificate currently served. Worked out "
            "from XCP_TLS_CERT where that is set; otherwise "
            "scripts/rotate-cert.py prints it."),
    Setting("XCP_NODE_BINDINGS", R.NODE, "",
            "File that keeps this node's signed certificate bindings across restarts. "
            "With it a renewed certificate gets the next number and the old one is "
            "still published for the changeover. Unset, every start signs number 1. "
            "Keep it with the node key: peers refuse a node whose count goes back."),
    Setting("XCP_SEED_PEERS", R.NODE, "",
            "Comma-separated domains to peer with at startup and check again every five "
            "minutes, e.g. 'use1.example.org,eun1.example.org', or domain=https://url "
            "where the address differs. This node introduces itself to each, so both "
            "sides verify. A seed is verified like a stranger and gets no extra trust. "
            "The node skips itself, so all can share one list. Unset, peers are "
            "forgotten at a restart."),
    Setting("XCP_NODE_OPERATOR", R.NODE, "anonymous",
            "Operator name published in the node record."),
    Setting("XCP_PRIVACY_NOTICE", R.NODE, "",
            "https:// address of your privacy notice. A gateway gives it in /health and to "
            "whoever joins; ROLE=directory links to it on its page."),
    # ── directory ──
    Setting("XCP_DIRECTORY_NODES", R.DIRECTORY, "",
            "ROLE=directory: comma-separated domains that are always listed, and shown as "
            "failing rather than dropped when they are down."),
    Setting("XCP_DIRECTORY_FILE", R.DIRECTORY, "",
            "ROLE=directory: file that keeps the list across restarts. Unset, gateways "
            "that joined are forgotten when it restarts."),
    Setting("XCP_DIRECTORY_INTERVAL", R.DIRECTORY, "120",
            "ROLE=directory: seconds between checks of every listed gateway."),
    Setting("XCP_DIRECTORY_NAME", R.DIRECTORY, "XCP gateway directory",
            "ROLE=directory: the name shown at the top of the page."),
    Setting("XCP_DIRECTORY_DOMAIN", R.DIRECTORY, "",
            "ROLE=directory: the directory's own domain. Each gateway that joins gets a name "
            "under it, which forwards to the gateway while it passes its checks. Needs a "
            "wildcard DNS record. Unset, no names are given."),
    Setting("XCP_DIRECTORY_NAME_CERTS", R.DIRECTORY, "",
            "ROLE=directory: folder with <name>/cert.pem and key.pem for each of those names, "
            "where TLS ends in the directory."),
    Setting("XCP_DIRECTORY_PROOFS", R.DIRECTORY, "",
            "ROLE=directory: JSON object of plain-text files to show under /.well-known/, by "
            "which a marketplace sees that its publisher runs this domain, e.g. "
            '{"openai-apps-challenge": "token"}. Everyone can read them.'),
    Setting("XCP_DIRECTORY_URL", R.DIRECTORY, "",
            "ROLE=directory: its public address, as written in what it tells agents. Unset, the "
            "address each request came to."),
    Setting("XCP_DIRECTORY_CHECKERS", R.DIRECTORY, "",
            "ROLE=directory: file with the public keys of the agents that check the "
            "integrations, as `xcp identity` prints it. Set, the directory takes their "
            "reports, shows them as synthetic monitoring, and publishes the keys so that "
            "the agents can prove its domain. Needs XCP_DIRECTORY_URL."),
    # ── wrappers ──
    Setting("XCP_WRAPPER_MAX_PER_AGENT", R.WRAPPER, "16",
            "Calls one agent may have waiting on the upstream at once, in each "
            "wrapper process."),
    Setting("XCP_WRAPPER_MAX_IN_FLIGHT", R.WRAPPER, "64",
            "Calls a wrapper process may have waiting on the upstream at once, "
            "for all agents together."),
    Setting("XCP_SEAL_PRIVATE", R.WRAPPER, "",
            "Private key for sealed credentials. Without it a sealed "
            "wrapper refuses to start, because regenerating silently "
            "invalidates every credential already sealed to it.", secret=True),
    Setting("XCP_SEAL_PREVIOUS", R.WRAPPER, "",
            "Comma-separated previous sealing keys, accepted during a rotation "
            "so in-flight requests do not break.", secret=True),
    Setting("XCP_SEAL_EPHEMERAL", R.WRAPPER, "0",
            "Accept a throwaway sealing key. Every restart invalidates every "
            "sealed credential; local testing only.", unsafe=True),
    Setting("UPSTREAM_CREDENTIAL", R.WRAPPER, "",
            "Fallback upstream credential when no vault backend is configured. "
            "Prefer a vault:// reference.", secret=True),
    # ── telemetry ──
    Setting("XCP_OTEL", R.TELEMETRY, "0",
            "Enable OpenTelemetry. Off by default; without it every "
            "instrumentation call is a no-op and the node behaves identically, "
            "so enabling it is a deliberate act rather than a default."),
    Setting("XCP_OTEL_DETAIL", R.TELEMETRY, "scrubbed",
            "scrubbed | hosts | full. `full` exports raw agent ids, scopes and "
            "hostnames — self-hosted collectors only. Sending it to a vendor is "
            "a new processor and usually an international transfer.",
            unsafe=True),
    Setting("OTEL_EXPORTER_OTLP_ENDPOINT", R.TELEMETRY, "",
            "Collector endpoint. Enabled with no endpoint sends spans to the "
            "console, which is work nobody collects."),
    Setting("OTEL_SERVICE_NAME", R.TELEMETRY, "xcp-gateway",
            "Service name on exported telemetry."),
    Setting("XCP_SECRET_*", R.GATEWAY, "",
            "Prefix for the env secret backend, e.g. "
            "XCP_SECRET_CONNECTORS_GITHUB_CLIENT_ID. Development only.",
            secret=True),
    # ── tooling ──
    Setting("GH_TOKEN", R.TOOLING, "",
            "GitHub token for catalog harvesting and contract artifacts. Never "
            "needed by a running node.", secret=True),
    Setting("GITHUB_TOKEN", R.TOOLING, "",
            "Alias for GH_TOKEN, checked second. Present because CI runners set "
            "this name by convention; a running node never needs either.",
            secret=True),
    Setting("SOLC", R.TOOLING, "", "Path to solc for contract compilation."),
    Setting("XCP_KEY", R.TOOLING, "",
            "The key that `python -m protocol.signing upgrade` or `who` reads.",
            secret=True),
    Setting("RPC_URL", R.TOOLING, "", "RPC endpoint for contract deployment."),
    Setting("DEPLOYER_KEY", R.TOOLING, "",
            "Deployment key. Read from the environment and never written "
            "anywhere.", secret=True),
    Setting("NO_COLOR", R.TOOLING, "",
            "Disable ANSI colour in CLI output. Honours the no-color.org "
            "convention, so setting it to any value suppresses escape codes — "
            "useful when piping triage output into an incident ticket."),
)

_BY_NAME = {s.name: s for s in SETTINGS}


def get(name: str) -> Optional[Setting]:
    if name in _BY_NAME:
        return _BY_NAME[name]
    for s in SETTINGS:                      # prefix forms like XCP_SECRET_*
        if s.name.endswith("*") and name.startswith(s.name[:-1]):
            return s
    return None


def for_role(role: Role) -> list[Setting]:
    return [s for s in SETTINGS if s.role is role]


def unsafe() -> list[Setting]:
    return [s for s in SETTINGS if s.unsafe]


def secrets() -> list[Setting]:
    return [s for s in SETTINGS if s.secret]


def table(role: Optional[Role] = None, only_unsafe: bool = False) -> str:
    items = for_role(role) if role else list(SETTINGS)
    if only_unsafe:
        items = [s for s in items if s.unsafe]
    lines = [f"  {'setting':<32}{'role':<11}{'default':<14}"]
    for s in items:
        mark = "!" if s.unsafe else ("#" if s.secret else " ")
        lines.append(f" {mark}{s.name:<32}{s.role.value:<11}"
                     f"{(s.default or '—'):<14}{s.description[:58]}")
    lines.append("\n  ! weakens a control    # secret, never commit")
    return "\n".join(lines)


__all__ = ["Setting", "Role", "SETTINGS", "get", "for_role", "unsafe",
           "secrets", "table"]
