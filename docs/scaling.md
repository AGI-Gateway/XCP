# Scaling to 10x and 100x

What limits a gateway's calls per second, what was done about it, and what is left.
Everything in a table was measured. Everything called an estimate was not.

**Setup.** One gateway on one core. The tool server and the load generator share a second
core of the same machine, over loopback, with 16 callers. Runs of the same code differ by up
to 20%. "Light" is identity and a signed mandate. "Full" adds TLS with client certificates,
policy, limits, retry keys and the journal.

## Where it stands

| Calls per second, full checks | One core | Processor time per call |
|---|---:|---:|
| Python, before this work | 323 | about 3 ms |
| Python, now | 440 to 540 | 1.6 to 1.9 ms |
| [Compiled gateway](compiled-gateway.md) | 3,140 | 0.22 ms |
| Compiled gateway, 64 callers | 3,740 | 0.20 ms |
| Compiled gateway, 64 callers, two cores shared with the load | 7,200 | 0.16 ms |
| agentgateway 1.8.1, comparable checks | 3,313 | |

The agentgateway build lacked its full release optimisation, so it is faster than shown.
Python with light checks went from 533 to 1,160.

**So: 10 times on one core and 22 times on this two-core machine, measured. 100 times,
about 32,000 a second, is an estimate.** At 0.16 to 0.22 ms a call it needs 5 to 7 cores,
in one machine or several. The test machine has two, so it was not measured. Tool servers
usually become the limit first.

## What was done

### 1. Waiting for Redis no longer stops everything

With `XCP_SHARED_STATE`, a Python gateway asked Redis up to 9 questions for each call and
stood still for each answer. Those questions now wait on threads (`XCP_SHARED_THREADS`)
while other calls go on:

| Extra distance to Redis | Before | Now |
|---|---:|---:|
| none (same machine) | about 400 | 360 |
| 0.5 ms (same region) | about 60 | 380 |
| 2 ms | about 40 | 290 |

Handing work to threads costs a little, which shows where Redis is on the same machine.
One call still takes as long as its questions take. Threads do not make Python use more
than one core: for that, run more gateways, or the compiled one.

### 2. A compiled gateway that uses every core

What every call goes through was written again in Go. Two decisions carry it, and neither
depends on the language:

- **One log is both the journal and the state.** The Python gateway makes two database
  commits and two journal writes for a call. The compiled one appends records, and
  everyone waiting at that moment shares one disk sync.
- **Verify once, compare after that.** A signature is checked when it is first seen.
  Expiry, scope, agent and revocation are checked every time.

Go rather than Rust, which an earlier version of this page recommended: the prototype was
in Go, and its standard library has the TLS and HTTP this needs. It is a third
implementation to keep in step, so the tests compare it with the Python one.

### 3. Each agent has a home

Budgets, retry keys and limits all belong to one agent. So each agent is counted by one
gateway, chosen by its certificate, in memory. This is what lets added machines add speed.
See [several gateways](compiled-gateway.md#several-gateways).

## What is left

- **Take over when a home fails.** Today its agents wait until it is back. Another gateway
  could follow its journal and take over once it has read all of it.
- **Start faster.** A restart reads 24 hours of journal. After a day at 1,000 calls a second,
  that is about 5 minutes on 8 cores (an estimate), and at 32,000 it is hours. A saved
  summary would shorten it.
- **Purposes, approvals and approved tools** in the compiled gateway.
- **Totals shared by many agents.** They could be given out in portions to each gateway.
- **Fewer bytes for each call.** A connection that has proved its mandate need not send it
  again.

## What not to do

- **Not a cache of decisions.** An "allowed" that is remembered outlives a revocation.
- **Not a journal written later.** It would be faster, and there would be calls nobody
  can account for.
- **Not counting locally while Redis is away.** Each gateway would allow the full budget.
- **Not more workers behind one SQLite file.** They take turns to write.

## Measure it yourself

`make bench` measures the Python gateway in this repository. The harness used here, with
its load generator and tool server, is not part of it.
