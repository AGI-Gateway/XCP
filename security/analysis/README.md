# Mechanical security analysis

Checks that do not depend on anyone's judgment. **Not a substitute for human review**: see
[what this is not](#what-this-is-not).

| Method | What makes it independent |
|---|---|
| `fuzz_binding.py` | Falsifiability. A digest collision is a concrete object, found or not |
| `differential.py` | Two implementations written separately. If they disagree, at least one is wrong |
| `bandit` | A different method, applied mechanically |

## What they hold in place

- **The binding digest refuses input that is not in canonical form.** It does not normalise,
  because that assumes every parser downstream normalises identically. A gateway that strips
  a space and an upstream that does not would disagree about which tool was approved.
- **A mandate without an expiry is refused.** An absent expiry is not an infinite one.
- **A malformed scope list is absent authority**, not universal authority.
- **Identity fields are parsed strictly**, so `+42001` is not `42001`.
- **Whitespace around a field value is removed as RFC 9110 defines it,** and nothing else is.

## Results

- Binding digest: every one of 216 small triples, 4,000 random ones and 12 adversarial
  pairs. No collision.
- Differential: 21 adversarial inputs. The Python and Node gateways agree.
- Bandit: no high-severity findings.

## What this is not

1. **No human security review.** These methods find what they are pointed at. They would not
   find a flaw in the threat model, which is what told them where to look.
2. **The code and the analysis share an author.** A blind spot in one is likely in the other.
3. **Agreement is weak evidence.** Two implementations can share a misunderstanding.
4. **No collision found is not proof that none exists.** The search is bounded.
