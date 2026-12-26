# Tracing and the journal

One question to answer after the fact: what did this agent do, for whom, and why was
it allowed? XCP gives each workflow one trace ID, writes every decision to a file that
shows tampering, and points out things a person should look at.

## One ID for the whole workflow

XCP uses the W3C `traceparent` header, which most tracing tools already read.

- An agent that sends one keeps its trace. The gateway passes it on to the tool, and
  to the next gateway when work is delegated.
- An agent that doesn't gets a new trace for each call. The Python client sends one
  for you, the same for the life of the client.
- Every answer carries `XCP-Trace-Id`.

With `XCP_OTEL=1`, spans join the same trace.

## The journal

Set `XCP_JOURNAL=/var/lib/xcp/journal.jsonl`. The production profile requires it.

Each line records the agent, tier and standing, the signed purpose, the target, what
was decided and why, and how it ended. It holds a digest of the arguments, never the
arguments or the answer. **The call is recorded before it is sent. If it can't be
recorded, it isn't made.**

```bash
python -m telemetry.journal show journal.jsonl --trace 4bf92f…     # one workflow
python -m telemetry.journal verify journal.jsonl                   # was it changed?
```

Each line commits to the one before, so an edited, removed, added or reordered line
shows. Two changes don't show from the file alone: cutting lines off the end, and
rewriting the whole file. For those, [send records to your security
tool](production.md#2-send-records-to-your-security-tool), or save a checkpoint somewhere
the gateway's operator can't change:

```bash
curl -H "Authorization: Bearer $XCP_ADMIN_TOKEN" $GATEWAY/admin/journal/checkpoint > c.json
python -m telemetry.journal verify journal.jsonl --checkpoint c.json --signer 0x…
```

The checkpoint is signed when `XCP_NODE_KEY` is set.

## Suspicious tool results

Tool answers are checked for text that reads like instructions to the agent. By default
XCP passes the answer on with a warning: an `XCP-Content-Warning` header, and
`xcp/content-warning` in the result's `_meta`. `XCP_TOOL_RESULTS=withhold` hides the
answer instead. The call has already happened either way.

## Alerts

`GET /admin/alerts` lists the latest 500. They are also in the journal.

| Alert | Meaning |
|---|---|
| `suspicious-result` | A tool's answer reads like instructions |
| `acted-after-warning` | The agent then used a different tool within ten minutes |
| `off-purpose` | A call named a purpose that doesn't cover it |
| `new-behaviour` | A tool the agent never used in its first 50 calls |
| `many-refusals` | Five of its last twenty calls were refused |
| `tool-changed` | A tool differs from [the one a person approved](production.md#1-approve-the-tools). This one is also refused. |

**Alerts never stop a call.** Mandates, policy, tiers, brakes and the approved tool
list do that. A
pattern is a reason for a person to look.

## What it doesn't do

- **It can't read an agent's mind.** It compares what the agent does with the purpose
  a person signed. An agent that misbehaves inside its purpose raises nothing.
- **The scan knows common phrasings only.** A new one gets past it, and an honest
  article about prompt injection sets it off. Answers over 1 MB are marked, not scanned.
- **XCP sends no messages itself.** [Send the journal to your security
  tool](production.md#2-send-records-to-your-security-tool) and let it raise the alarm.
- **Unknown callers aren't in the journal**, or anyone could fill the disk. They are
  in the ordinary logs.
- **The file is never rotated or shared.** Each gateway keeps its own. To start a new
  one, save a checkpoint, stop the gateway, move the file and start again.
- **It proves the record wasn't changed later**, not that the gateway wrote the truth.
- **Alert history resets on restart**, and each worker keeps its own.
