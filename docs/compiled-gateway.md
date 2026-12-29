# The compiled gateway

A second gateway, written in Go, for when tool calls per second matter. It takes the same
settings and makes the same decisions as the Python gateway, about 7 times faster on one
core. It uses every core it is given, and several of them share the agents between them.

It does **not** do everything the Python gateway does. If a setting asks for something it
lacks, it refuses to start and lists every such setting.

## What it does

| Does | Does not, so refuses to start |
|---|---|
| TLS 1.3, and the caller's certificate as its identity | Verifier services, ERC-8004, OAuth tokens |
| Signed mandates, tiers, revocation, [post-quantum](post-quantum.md) signatures and TLS | Purposes and the three tiers (Hell, Hearth, Heaven) |
| Policy: scopes, amounts, daily totals | Rules that need a person's approval |
| Rate, in-flight and loop limits, retry keys | Approved tools (tool pins) |
| Argument checks, and marking results that read like instructions | The decision engine |
| `/mcp`, `/mcp/{server}` and `/v1/a2t/call`, over TCP and, if you want, [QUIC](quic.md) | Delegation between agents or nodes, tool chains, federation |
| A hash-chained journal, on disk before each call leaves | Alerts and OpenTelemetry. `/metrics` is there |

It is stricter than the Python gateway in three places. It refuses addresses written in odd
ways, a command straight after an accented letter, and two amounts in one call that differ
only in type (`1` and `true`).

## Start it

```bash
make fast                       # needs Go; the container image has it built

ROLE=fast XCP_PROFILE=production XCP_SECURITY=1 \
XCP_REGISTRAR=mtls XCP_CLIENT_CA_BUNDLE=/etc/xcp/agents-ca.pem \
XCP_TLS_CERT=/etc/xcp/server.pem XCP_TLS_KEY=/etc/xcp/server.key \
XCP_MANDATE_SIGNERS=0x… XCP_POLICY=/etc/xcp/policy.txt \
XCP_UPSTREAMS='{"orders": "https://orders.internal/mcp"}' \
XCP_JOURNAL=/var/lib/xcp/journal XCP_ADMIN_TOKEN=… ./entrypoint.sh
```

`XCP_JOURNAL` is a **directory** here. Agents need no `XCP-Agent-Identity` and open no
session: the certificate on the connection says who they are. `XCP-Trust-Tier` asks for a
tier, up to what a certificate can justify. The Helm chart does not offer this role yet.

`XCP_GLOBAL_RATE` is off here unless you set it. The Python default of 120,000 units a
minute is 400 calls a second. Limits for each agent are the same as in Python.

## How the threads work

- Every call runs on whichever core is free.
- What one agent has spent is behind that agent's own lock. Two calls by one agent cannot
  both take the last of its budget, and two agents never wait for each other.
- There is one journal chain for each core. Calls that arrive together share one disk sync.

## The journal is the memory

There is no database. Budgets, retry keys and revocations are read back from the journal
when it starts, so a crash forgets nothing that was allowed.

- **No record, no call.** If the disk is full or fails, calls stop with 503 and `/health`
  reports it.
- **An altered journal stops the start.** One half-written last line, as a power cut
  leaves, is accepted.
- `xcp-fast verify DIR` checks every chain. So does `telemetry.journal`, one file at a time.
- `GET /admin/journal/checkpoint` signs where every chain stands. Keep it elsewhere:
  without it, removing the newest records cannot be noticed.

Plan for its size: **about 1.2 KB for each call**. At 1,000 calls a second that is 100 GB a
day.

**A restart takes seconds.** Whenever a journal file is full (256 MB), what it comes to is
written beside it as a `.sum` file, and a restart reads that instead. 500,000 calls were
back in 0.8 seconds, against 12 when every record was read. Until it has finished, the
gateway answers nothing. What it reads:

- the unfinished file of each core in full, up to about 5 seconds;
- the summaries of the last 24 hours. Only retry keys take room there, 41 bytes each.

The chain holds the digest of every summary, so an edited one is not used and the file is
read in full. A journal file can be moved away **once it has its `.sum`**, which has to stay
for a day. A restart does not look for changes inside files that have a summary, only at
their length. `xcp-fast verify` checks all of it, so run that where you keep them.

A retry key takes about 90 bytes for its 24 hours. At `XCP_FAST_MAX_KEYS`, calls with a new
key are refused. The default of 5 million is 58 new keys a second, all day, so raise it if
most of your calls carry one: 1,000 a second needs 86 million, about 8 GB.

## Several gateways

Give each one the same list, and tell it which one it is:

```bash
XCP_FAST_NODE=a
XCP_FAST_NODES='{"a": {"url": "https://a.internal:8080", "footprint": "0x…"},
                 "b": {"url": "https://b.internal:8080", "footprint": "0x…"}}'
```

The footprint is that of the gateway's own certificate, which must be valid for a server
and for a client. Each agent has one home, worked out from its certificate. Any gateway can
be called; one that is not the agent's home passes the call on. So one budget stays one
budget, nothing is asked of a database, and more gateways carry more agents.

| When | What happens |
|---|---|
| A gateway is down | Its agents get 503 until it is back. The others are served. Nobody takes over, because nobody else knows what its agents have spent |
| An agent is revoked | Every gateway is told. If its home cannot be reached, the answer is 502 and names it, and the home learns of it as it starts |
| The lists differ | Gateways compare them every 5 seconds, and stop deciding while they differ |
| You change the list | Each gateway refuses to start until `XCP_FAST_RING_RESET=1` is given once. Agents that move start new budgets and lose their retry keys, so do it when all have been quiet for a day |

A gateway started for the first time, with an empty journal, cannot know that the list used
to be another one. Start the old ones first, so that it is told.

**One agent is not made faster by more gateways.** Its calls are counted in one place.

## How it is tested

`tests/test_fastpath.py` gives both gateways thousands of random policies, arguments,
mandates and results, and compares the answers. The live tests cover races for a key and a
budget, crashes, full disks, altered journals and groups of three, under Go's race
detector. `tests/test_quic.py` does the same for [QUIC](quic.md). It has had **no outside review** and no production use.

If you find a difference that lets a call through, treat it as a vulnerability and follow
[the security policy](https://github.com/AGI-Gateway/XCP/blob/main/SECURITY.md).
