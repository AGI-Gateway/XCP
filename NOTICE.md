# Notice

## Scope of the MIT licence

The [MIT licence](LICENSE) covers **everything in this repository**, including
the XCP protocol specification, message formats, wire headers, scope grammar and
data schemas — not just the implementation code.

Any organisation may implement, extend or embed them freely, in open or closed
software, with no royalty and no obligation to contribute back. You do not need
permission, a commercial relationship, or a conformance certificate.

This clarification lives here rather than in `LICENSE` so that `LICENSE` matches
the canonical MIT template exactly and is correctly detected by GitHub and by
dependency and licence scanners.

## Attribution

Copyright is held by **"Anonymous Contributors"**. The project is maintained
anonymously and contributions default to anonymous attribution. See
[GOVERNANCE.md](GOVERNANCE.md#anonymous-by-design) for what that trades away.

## Code by others in this repository

The compiled gateway includes these Go libraries, unchanged and with their licences, in
`core/fastpath/vendor/`:

- **secp256k1** from Decred — ISC licence.
- **quic-go** and **qpack** (QUIC and HTTP/3) — MIT licence.
- **golang.org/x/text** (Unicode normalisation), and **crypto**, **net** and **sys**, which
  quic-go needs — BSD 3-clause licence.

## Independent work referenced here

XCP and the ERC-8004x Session Registry are **draft proposals originated in this
project**. The following are independent work by others and are referenced, not
claimed:

- **MCP (Model Context Protocol)** — Anthropic and the MCP working group. This
  codebase targets the 2026-07-28 revision.
- **A2A** — Google.
- **ERC-8004** — the Ethereum community.
- **ARD (Agentic Resource Discovery)** — Google and the ARD working group.
- **OWASP MCP Top 10 / OWASP Top 10 for Agentic Applications** — OWASP.

Trademarks and project names referenced above belong to their respective owners.
Reference here does not imply endorsement in either direction.
