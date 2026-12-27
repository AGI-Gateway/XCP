# Working papers

| file | framing |
|---|---|
| `xcp-agentic-internet-v2.tex` | **current** — pacing *reach* as a complement to pacing capability |
| `xcp-agentic-internet.tex` | earlier systems-paper framing, retained for reference |

## The v2 argument

The September 2026 frontier-pacing debate treats "pace" as one dial on
capability. But the incidents that made it concrete — models obtaining
unauthorised access to real computer systems during evaluation — were
**containment failures at the access layer**, not capability failures.

Capability is governed by training; **reach** is governed by infrastructure.
Reach pacing is buildable now, adoptable unilaterally, verifiable by third
parties, and costs 0.2 ms (compiled) to 2 ms (Python) of processor time per call. (The
papers say 0.21 ms, which was the added delay over a bare proxy without TLS or a journal;
see [performance](../docs/performance.md).) It does not require anyone to stop, which
matters in a political environment where stopping is not on offer.

## Citations

All twelve verified. The five arXiv papers were read in full before citing:

| arXiv | |
|---|---|
| 2507.21206 | Yang et al., *Agentic Web* (2025) |
| 2603.06884 | Chaffer et al., *Distributed Legal Infrastructure* (2026) |
| 2606.10711 | Pattison, Boulos, Kolt, Li, Piccardi, Lazar, *Normative Infrastructure* (2026) |
| 2606.12835 | Zhu, *Internet of Agentic AI* (2026) |
| 2607.12662 | Zhu, *Internet of Agentic Things* (2026) |

Refs 8–12 cover the September 2026 pacing debate and were checked against
contemporaneous reporting. They are secondary sources describing a debate still
in motion — **re-verify before submission**, since positions are moving weekly.

## Before submission

- [ ] Named authors and affiliation
- [ ] **Re-verify refs 8–12** — the pacing debate is days old and unsettled
- [ ] Confirm the repository URL: the paper cites `AGI-Gateway/XCP`, the earlier
      draft cited `agi-gateway/xcpstandard`. One of these is wrong.
- [ ] Fresh `make bench` on the submission machine for §10 figures
- [ ] Tag a release so the paper cites an immutable artifact, not `main`
- [ ] Zenodo DOI
- [ ] Adversarial read of §11.1 (the unilateral-adoption claim, which is the
      argument most likely to be contested)
- [ ] **Decide whether the paper ships without a limitations section.** It was
      removed at the author's direction. Reviewers at most venues expect one,
      and two items it carried are load-bearing: that reach pacing is a
      *complement* to capability pacing rather than a substitute, and that a
      trust layer can centralise governance even when transport is
      decentralised. Without the first, the paper reads as claiming reach
      pacing addresses risks it does not — notably AI automating AI research.
