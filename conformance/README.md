# Conformance

The black-box suite an implementation must pass to claim XCP. It imports nothing from the
implementation.

```bash
xcp conform http://127.0.0.1:8080 --profile core,security
```

The guide is [docs/conformance.md](../docs/conformance.md).
