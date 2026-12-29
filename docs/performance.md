# Measured performance

## What a gateway can carry

One gateway on one core, 16 callers at once, loopback, December 2026:

| | Calls per second | Processor time per call |
|---|---:|---:|
| Identity and a signed mandate | 1,160 | 0.86 ms |
| Everything: TLS and certificates, policy, limits, retry keys, journal | 440 to 540 | 1.6 to 1.9 ms |

**Plan capacity with these.** The [compiled gateway](compiled-gateway.md) carries 3,140 on
the same core with every control it has. [Scaling](scaling.md) covers several gateways.

The next table answers a narrower question: how much later one call at a time arrives than
through a bare Python proxy. Both sides pay for the same HTTP code, so the difference hides
that cost, and it is taken without TLS, saved budgets or the journal. **Do not read it as the
cost of XCP.**

Run it yourself: `make bench`. Numbers below are from a container with two cores,
over loopback, Python reference implementation.

## One call at a time: added delay over a bare proxy

| | p50 | p95 | p99 |
|---|---:|---:|---:|
| baseline proxy, no trust layer | 1.32 ms | 1.72 ms | 1.90 ms |
| XCP gateway: signed mandate, argument checks, limits | 1.71 ms | 1.95 ms | 2.24 ms |
| **added** | **+0.39 ms** | **+0.23 ms** | |

The middle one of three runs, December 2026. About 1.3% of a single 30 ms cross-region round
trip. The mandate's signature is verified on the first call that carries it and compared after
that. Every timed call differs from the last and must succeed.

A stranger's call that is refused before sign-in costs 0.59 ms.

## Over a poor network

Where packets are lost, the slowest calls take 25–60% less time over
[QUIC](quic.md#is-it-worth-it). In a data centre it gains nothing.

## Two things that must be in place

**Connection pooling.** Without it every call pays for a new TCP connection upstream, which
measured 24 ms. The gateway pools.

**Compiled ECDSA.** `eth-keys` calls its pure-Python implementation `NativeECCBackend`,
which reads like native code. Without `coincurve`:

| | pure Python | libsecp256k1 |
|---|---:|---:|
| credential mint | about 6,000 µs | **261 µs** |
| credential verify | about 6,500 µs | **132 µs** |

`coincurve` is a pinned dependency, the gateway warns at startup without it, and `/health`
reports `cryptoBackend` and `cryptoFastPath`.

## Primitives

| operation | p50 µs | p95 µs | note |
|---|---:|---:|---|
| `keccak256 (small payload)` | 7.7 | 8.4 |  |
| `scope_for (headers only, no body parse)` | 0.2 | 0.2 | the header-speed authorization path |
| `bind_digest (call binding)` | 13.7 | 16.1 |  |
| `credential mint (EIP-712 sign)` | 260.8 | 349.8 | client-side, once per call |
| `credential verify (signature recover)` | 131.8 | 207.9 | the dominant cost |
| `credential parse from header` | 7.5 | 8.1 |  |
| `trust lattice resolve` | 4.1 | 5.2 |  |
| `trust firewall decide (full)` | 275.9 | 348.4 | two signature checks: the call, and whose key it is |
| `rate limiter check` | 1.4 | 1.6 | runs on every request, pre- and post-auth |
| `call chain append` | 29.8 | 40.2 | O(1) per call |
| `call chain verify (50 records)` | 830.6 | 1287.7 |  |
| `receipt build + sign` | 1272.0 | 1589.0 |  |
| `sealed credential seal (hybrid)` | 114.1 | 163.6 | X25519 and ML-KEM-768 |
| `sealed credential unseal` | 178.1 | 234.9 | per call, only for hosted wrappers |
| `cert binding verify` | 433.2 | 480.7 | once per peer fetch, not per call |
| `crypto-shred seal (per record)` | 11.3 | 13.5 | only if personal data is recorded |

## Reading these honestly

- **Loopback removes network latency**, which makes the relative overhead look
  larger than in production. A real call pays 1–50 ms of RTT that dwarfs all of
  this.
- **Python is the reference, not the fast path.** The [compiled gateway](compiled-gateway.md)
  is.
- Single machine, no contention, no GC pressure from a real workload.
- Signature verification dominates. Everything else — scope derivation, the
  lattice, the rate limiter — is single-digit microseconds.
