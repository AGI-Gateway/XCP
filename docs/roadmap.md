# Roadmap

Ordered firmly, not dated. What exists is in the [changelog](https://github.com/AGI-Gateway/XCP/blob/main/CHANGELOG.md). Anything here is
a direction, not a promise.

## Next

- [ ] **An independent security audit.** The [review pack](https://github.com/AGI-Gateway/XCP/blob/main/docs/review-pack.md) is ready for one
- [ ] A Helm role for the [compiled gateway](https://github.com/AGI-Gateway/XCP/blob/main/docs/compiled-gateway.md)
- [ ] Take over an agent when its home gateway fails
- [ ] [QUIC](https://github.com/AGI-Gateway/XCP/blob/main/docs/quic.md) in the SDKs, and in the Python gateway once a library checks client certificates
- [ ] Purposes, approvals and approved tools in the compiled gateway
- [ ] Cancel a delegation, and have the destination report later whether an accepted task was done
- [ ] A test with bound tokens from a live Entra tenant

## Later

- [ ] The [segment format](https://github.com/AGI-Gateway/XCP/blob/main/rfc/README.md) of the Internet-Draft in the gateways, and `/mcp` in the Node gateway
- [ ] Java and .NET ports of the SDK
- [ ] Reputation written back to the ERC-8004 registry
- [ ] An ARD registry endpoint (`POST /search`)
- [ ] Builds that are reproducible bit for bit

## Needs outside validation first

- [ ] Standards work. The drafts are our own and no working group has adopted them
- [ ] Bonds and fees with real value. The contracts are unaudited

## Not planned

- **Another agent marketplace.** We index and verify; we don't intermediate.
- **Custody of keys or funds.** The gateway is a verifier and router, not a custodian.

## How to influence this

Open an issue. Items that no adopter asks for get dropped; items two or more organisations
need get pulled forward.
