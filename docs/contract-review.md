# Contract review

**No independent audit has been made of these contracts.** This page says what they
guarantee, what was checked, and which decisions a reviewer should challenge. An audit is
required before they hold anything of value: see
[Status](#status-and-what-is-still-missing).

## What they guarantee

Each has a test in `tests/test_contracts.py`, which compiles and runs the contracts.

- **A challenge needs proof.** `challengeDoubleClaim` verifies Merkle membership before it
  records a route id, so a stranger cannot poison an id and slash the honest node that
  bills it later.
- **A bond can be withdrawn.** `requestUnbond` and `withdrawBond`, after a cooldown longer
  than the challenge window.
- **Forfeited stake is accounted for** in `totalForfeited`.
- **The ABIs match the source.** They are generated, and CI fails if they drift.

## Design decisions a reviewer should challenge

**Forfeited stake is burned.** A slash must be a deterrent, not a revenue
stream; making the remainder withdrawable would create a party that profits from
slashing others. The cost is that value leaves the system permanently.

**Challenger reward is 20%.** High enough that someone has a reason to watch,
low enough that frivolous challenges are unattractive. The number is a guess and
has not been modelled.

**Claims are optimistic.** A node posts a commitment and withdraws after a
window. This is only as strong as the assumption that somebody checks — weak in
a sparse federation. Consider a longer window or a paid watcher early on.

**`UNBOND_DELAY` (14d) exceeds `CHALLENGE_WINDOW` (7d)** so an operator cannot
post a fraudulent claim and exit before anyone can contest it. Tested.

## What was checked

- Compiles clean under solc 0.8.24 with the optimiser, no warnings.
- Deployed to an in-process EVM and exercised: registration, bonds, revocation,
  cluster membership proofs, claim lifecycle, challenge, slash, unbond.
- Access control: under-bonded registration, stranger revoke, stranger unbond,
  duplicate registration, early settle, early withdraw — all revert.
- Effects precede interactions in `_slash` and `withdrawBond` (CEI).
- CI recompiles and fails if the committed ABIs drift from the sources.

## Status and what is still missing

- **No independent audit.** No formal verification, no fuzzing, no economic
  modelling of the bond and reward parameters.
- **Never deployed to a public network.** `scripts/deploy-contracts.py` runs
  against an in-process EVM by default; point it at a testnet RPC to deploy.
- **No reentrancy guard.** The two external calls follow checks-effects-
  interactions, which is sufficient for the current shape, but a reviewer should
  confirm that holds as the contract grows.
- **Gas is unmeasured** beyond deployment cost.
- Staking real value is a regulated activity in most jurisdictions. Get legal
  advice before this holds anything.
