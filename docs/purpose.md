# Purpose and background

A mandate says what an agent may do. A **purpose record** says what the work is
for, who stands behind it, and which laws it cites. A person signs it, the
operator holds it, and the gateway refuses calls that don't fit.

This is how XCP supports commandments 2 (*make no idol of the metric*) and
5 (*honour those who came before you*) of the
[charter](https://github.com/AGI-Gateway/XCP#the-xcp-charter). It is off until
you set `XCP_PURPOSES`.

## Set one up

```bash
python -m trust.purpose template > purposes.json      # then edit it
XCP_PURPOSE_KEY=0x… python -m trust.purpose sign purposes.json
python -m trust.purpose check purposes.json --signer 0xYourAddress

XCP_PURPOSES=purposes.json XCP_PURPOSE_SIGNERS=0xYourAddress …   # gateway
```

Keep the signing key with the person who sets the purpose. An agent that holds
it can write its own purposes.

Agents then name the purpose on each call: `XCP-Purpose: invoice-triage`.

## What the record holds

| Field | Meaning | At the gateway |
|---|---|---|
| `statement`, `beneficiaries` | What the work is for and who it helps | Must be present |
| `agents` | Certificate footprints allowed to act for it | Others are refused |
| `scopes` | What the purpose needs; `*` alone is not accepted | Anything else is refused, even with a wider mandate |
| `metrics` | Each number optimised, what it stands for, and when to stop trusting it | Must be complete; the stop condition is for people to watch |
| `background.organisation`, `jurisdiction`, `accountable` | Who is behind the agent | Sent upstream |
| `background.laws` | Each law cited, why it applies, and scopes it `forbids` | Forbidden scopes are refused, even if also listed in `scopes` |
| `background.humanFallback` | How people do the work without the agent | Must be present |
| `notAfter`, `reviewAfterCalls` | At most 90 days, and a number of calls | Then refused until a person signs again |

The tool receives `XCP-Agent-Background`: the organisation, jurisdiction, cited
laws, accountable role and record digest, taken from the signed record and not
from the agent. Don't put personal data in those fields.

## When the number and the purpose diverge

XCP can't see that happen. When a person does, they stop the whole workflow:

```bash
curl -X POST $GATEWAY/admin/purpose/suspend \
  -H "Authorization: Bearer $XCP_ADMIN_TOKEN" \
  -d '{"purpose": "invoice-triage", "reason": "3% of the sample misfiled"}'
```

## What this does not prove

- That the purpose is good, or that the agent sincerely pursues it.
- That the organisation exists, or that the cited laws are the right ones. The
  record shows that a trusted signer said so. This is not legal advice.
- Call counts and suspensions live in one gateway's memory. A restart clears
  them and replicas don't share them, so remove the record to end a purpose for
  good.
- A relayed call is checked against the serving gateway's own register, so both
  gateways need the record.
