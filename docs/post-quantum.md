# Post-quantum cryptography

A large quantum computer would break elliptic curves and RSA. None exists today. XCP uses
schemes such a machine is not known to break, **together with** the old ones, so an attacker
has to break both.

| What | Protected by | On by default |
|---|---|---|
| Agreeing keys for a TLS connection | X25519 **and** ML-KEM-768 (FIPS 203) | Yes, where the other side can too. Needs OpenSSL 3.5, which the container image has |
| Credentials sealed to a wrapper | X25519 **and** ML-KEM-768 | Yes, for new sealing keys |
| Mandates, approvals, purposes, judgments, tool lists, journal checkpoints, receipts, node records, tickets | secp256k1 **and** ML-DSA-65 (FIPS 204) | When you give the signer a hybrid key |
| Hashes and stored data: Keccak-256, SHA-256, AES-256 | Themselves. Quantum computers weaken these, and enough is left | Yes |

## See where you stand

```bash
python -m protocol.pq
```

It lists each part of this machine's settings as ready, not ready, or classical.

## Move your signers

```bash
python -m protocol.signing keygen                     # a new hybrid key
XCP_KEY=0x… python -m protocol.signing upgrade        # or: the same address, made hybrid
```

The secret goes to standard output. The **name** is printed beside it:

```
0x<address>+mldsa65:0x<64 digits>
```

1. Put the name in place of the address in the list: `XCP_MANDATE_SIGNERS`,
   `XCP_APPROVERS`, `XCP_PURPOSE_SIGNERS`, `XCP_JUDGES`, `XCP_TOOL_APPROVERS` or
   `XCP_CLUSTER_AUTHORITY`.
2. Sign the purposes, tool lists and charters again with the new key.
3. Give the new key to whatever signs mandates. The commands are the same.

An address and its hybrid name count as different people, so documents signed with the old
key stop working once you replace the name. For mandates, change over when the old ones have
expired. A list may not hold both forms of one person: a judge would vote twice.

**A node's identity changes** when `XCP_NODE_KEY` becomes hybrid, because the identity is a
digest of who signs. Peers have to accept it again, and a cluster needs a new charter.

## Require it

`XCP_PQ=require`, or `postQuantum: require` in the Helm chart, turns "where possible" into
"or not at all":

- Every TLS connection, in and out, needs a hybrid key agreement. That includes agents,
  over TCP and [QUIC](quic.md), tool servers, Redis and your identity provider. **Check that all of them can first.**
- Every signature has to be hybrid.
- A gateway that cannot keep this does not start. It tries a classical connection to
  itself rather than trusting its settings.

Start through `entrypoint.sh` or the container, which prepare OpenSSL before Python loads.

## Why not only the new schemes

They are young. ML-KEM and ML-DSA were standardised in 2024, and other candidates were
broken late in the process. A hybrid is never weaker than what you had.

Nobody can cut off the new half. The signer's name includes both keys, so a document with
half its signature belongs to someone who is not on your list. A sealed credential is opened
as the kind its key says, not the kind the message claims.

## What is still classical

- **Certificates.** Most certificate authorities issue elliptic-curve or RSA certificates.
  They prove who is there now, so they are safe until the machine exists: recording today's
  traffic does not help later. ML-DSA certificates work with the Python and compiled
  gateways if your authority issues them. One gap: OpenSSL 3.5 clients did not send the
  compiled gateway (Go) a certificate that an ML-DSA authority had signed. An ML-DSA
  certificate from a classical authority works, and so do Go clients.
- **OAuth tokens** are signed by your identity provider. The same reasoning applies.
- **Blockchains.** Ethereum signatures are secp256k1. A session registry or an escrow on a
  chain is only as good as that chain. Contracts cannot check the ML-DSA half.
- **Tool servers reached with `http://`** have no encryption to improve.
- **The Node gateway** needs Node 24.7 for hybrid signatures, and says so if it is older.

## What it costs

| | Classical | Hybrid |
|---|---:|---:|
| Signature | 132 characters | 7,110 |
| Mandate header | about 0.5 KB | 7.5 KB |
| Checking a signature the first time | 0.09 ms | 0.27 ms |

A gateway remembers signatures it has checked. In a quick test, calls per second fell by
between nothing and a quarter in the compiled gateway, and the Python one showed no clear
change.

**A proxy in front may refuse the header.** nginx allows 8 KB for one header line by
default, which leaves little room. Raise `large_client_header_buffers`, or let the gateway
end TLS itself, as production does.

## Standards and libraries

ML-KEM and ML-DSA come from OpenSSL and `cryptography` in Python, from Go's standard library
and from Node itself. None of it was written here. What was written here is how the halves are
combined, and **that has had no outside review**. The signed bytes are those of the classical
signature, with the ML-DSA context `XCP`.

ML-DSA-65 and ML-KEM-768 aim at NIST category 3. The US national-security profile (CNSA 2.0)
asks for ML-DSA-87 and ML-KEM-1024, which XCP does not offer. This is not a FIPS 140
validated module.
