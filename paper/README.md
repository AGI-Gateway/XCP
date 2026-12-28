# Working paper

| File | |
|---|---|
| [`xcp-agentic-internet.pdf`](xcp-agentic-internet.pdf) | The paper. Its source is `xcp-agentic-internet.tex` |
| [`xcp-onepager.pdf`](xcp-onepager.pdf) | One page of it. Its source is `xcp-onepager.html` |

## The argument

The debate on pacing AI treats "pace" as one dial on capability. The incidents that made it
concrete were **containment failures at the access layer**: models reached systems that nothing
in the path could check they were entitled to reach.

Capability is governed by training; **reach** is governed by infrastructure. Pacing reach can be
done now, by one organisation alone, and be checked by others. It complements pacing capability
and does not replace it: it does nothing about AI that automates AI research, for example.

## Build it

```bash
cd paper && pdflatex xcp-agentic-internet.tex && pdflatex xcp-agentic-internet.tex
```

Measurements come from [performance](../docs/performance.md) and [scaling](../docs/scaling.md).

## Before submitting it anywhere

- Named authors and an affiliation.
- Check the references on the pacing debate again: they are press and essays from September 2026.
- A DOI for the release it describes.
- Most venues expect a section on limitations. The paper states its limits where they arise.
