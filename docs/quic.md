# QUIC

Agents can call the [compiled gateway](compiled-gateway.md) over QUIC as well as over TCP.
QUIC runs on UDP and carries HTTP/3. It is off until you give it a port:

```bash
ROLE=fast XCP_QUIC_PORT=8443 PORT=8443 …        # TCP and UDP may have the same number
docker run -e ROLE=fast … -p 8443:8443/tcp -p 8443:8443/udp ghcr.io/agi-gateway/xcp
```

It is the same gateway. Mandates, budgets, retry keys, limits, revocation and the journal are
shared, so a call that is sent once by each way is still made once.

## Is it worth it?

| Your agents are | Then |
|---|---|
| In the same data centre | **Stay with TCP.** QUIC is no faster there and costs the gateway about 18% more processor for each call |
| Far away, on a clean network | It helps those that connect often. One that has been here before, and kept the token it was given, is answered after two round trips and not three |
| On phones, vehicles, wifi | **Use it.** The slowest calls take 25–60% less time, and a change of network does not interrupt them |

Milliseconds for a call, middle one of four runs. December 2026, on GitHub's machines with
delay and loss added on purpose:

| Network | | TCP, typical | QUIC, typical | TCP, slowest 1% | QUIC, slowest 1% |
|---|---|---:|---:|---:|---:|
| 1 ms, nothing lost | open connection | 2 | 3 | 17 | 7 |
| 40 ms, nothing lost | new connection | 123 | 125 | 137 | 206 |
| | been here before, with its token | 123 | **84** | 137 | 130 |
| 80 ms, 1% lost each way | new connection | 243 | 244 | 1,269 | **485** |
| | been here before | 243 | **163** | 1,269 | **406** |
| | open connection | 82 | 82 | 372 | **172** |
| 120 ms, 3% lost each way | new connection | 363 | 364 | 1,704 | **925** |
| | open connection | 122 | 122 | 484 | **362** |

With nothing lost, the slowest 1% varied several times over from run to run, for both. Take
nothing from those cells. Repeat it with `sudo make bench-quic`. TCP had a connection for each
call in progress, and QUIC one for all of them.

## What it does differently, for safety

| | |
|---|---|
| **No early data** | QUIC lets a client send a request in its first packet (0-RTT). Whoever recorded that packet could send it again, so the gateway never accepts it. It gives out no session tickets, so a client can't even try, and shows that it holds its key each time |
| **A certificate or nothing** | Over TCP a stranger may ask `/health`. Here the handshake fails without a certificate from your CA |
| **Only what agents need** | `/mcp`, `/v1/a2t/call` and `/v1/session/open`. Admin, metrics and health stay on TCP |
| **An address has to answer first** | Anyone can write a false sender on a UDP packet. The gateway replies with a small question, and remembers and spends nothing until it is answered. This is the extra round trip of a first visit |
| **A call counts as a connection** | A hundred calls fit in one QUIC connection. Each takes a place under `XCP_MAX_CONNECTIONS` and `XCP_MAX_CONNECTIONS_PER_ADDRESS`, or those limits would be a hundred times looser |
| **Unfinished calls run out** | A connection may drop 100 calls that it has begun, and then two a second. After that it is closed. This is the "rapid reset" that hurt HTTP/2 servers in 2023 |
| **The rest as over TCP** | Certificates, `XCP_PQ=require`, and the limits on headers, bodies and time |

An agent that moves from wifi to mobile keeps its connection, its identity and its budget.
Its certificate says who it is, not its address.

## Connect to it

HTTP/3, with a client certificate. Tested with two clients that share no code: Go's quic-go
and Python's aioquic.

```go
client := &http.Client{Transport: &http3.Transport{
	TLSClientConfig: &tls.Config{Certificates: []tls.Certificate{agent}, RootCAs: gatewayCA},
	QUICConfig:      &quic.Config{TokenStore: quic.NewLRUTokenStore(1, 4)}, // saves a round trip
}}
```

Answers over TCP carry `Alt-Svc`, which tells a client that HTTP/3 is there and on which port.
Publish the same number to the outside. Keep TCP open as well: some networks block UDP, and a
client should then use TCP.

XCP's own Python, npm and Go packages still call over TCP.

## Before you turn it on

- **Open the UDP port** in your firewall and load balancer. The Helm chart has no QUIC.
- **Don't put a proxy that ends QUIC in front.** The gateway would see its certificate, not
  the agent's.
- **Give each gateway its own address for QUIC.** Behind one shared address, an agent that
  changes network can arrive at a gateway that does not know its connection. It then has to
  connect again.
- **Raise the UDP buffers** if the gateway warns about them at start:
  `sysctl -w net.core.rmem_max=7500000 net.core.wmem_max=7500000`.
- **After a crash**, clients notice by their own time limit, since there is no kernel to tell
  them. A normal stop lets calls finish and tells them to go.

## What does not have it

- **The Python gateway.** The Python library for QUIC marks its check of client certificates
  as being for tests, and here that check is who the caller is. With `XCP_QUIC_PORT` set, this
  gateway refuses to start. The Node gateways don't know the setting.
- **Connections between gateways**, and from a gateway to its tools. They are few and long-lived.

QUIC is a large addition to the compiled gateway: quic-go 0.67.0, kept in the repository and
compared with Go's public checksum log. **Nobody outside the project has reviewed how it is used
here.** Leave it off if you don't need it.

## In the Internet-Draft

[The encapsulation draft](https://github.com/AGI-Gateway/XCP/blob/main/rfc/draft-agigateway-agentproto-xcp-00.txt)
says in Section 9.2 how XCP's own segments run over QUIC. `rfc/xcp_quic.py` is a reference for
it and not for use. No new version of QUIC is needed, and none is proposed.

| Rule | Why |
|---|---|
| A stream for each XCP connection | One that is held up does not hold up the others |
| No early data, even if the library below would take it | It can be recorded and sent again |
| The end of a stream says nothing about an action | It isn't sealed by the agent. A proxy can cause it |
| Limits on streams over time | Opening and dropping them quickly never reaches a limit on how many are open |
| After a loss, attach again and send the same octets | The answer is repeated and the action is not |
