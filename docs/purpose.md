# Purpose and the three tiers

A mandate says what an agent may do. A **purpose record** says what the work is
for, who stands behind it, and which laws it cites. A person signs it and the
operator holds it. Work that serves a signed purpose reaches further than work
that doesn't.

This supports the
[charter](https://github.com/AGI-Gateway/XCP#the-xcp-charter), commandments 2 and
5 above all. It is off until you set `XCP_PURPOSES`.

## The tiers

| | Hell (penitent) | Hearth (purgatory) | Heaven (plenary) |
|---|---|---|---|
| **Gets in** | By default, or through an [open door](open-door.md) | A valid signed purpose that covers the call, and a mandate signed by someone in `XCP_MANDATE_SIGNERS` | Every judge votes for it, and each call carries a [bound OAuth token](heaven.md) |
| **Can reach** | Hell | Hearth, Hell | Heaven, Hearth, Hell |
| **On a conflict** | All of that agent's Hell traffic is killed | Recorded for the judges | Returns to Hearth |
| **Moves by** | Two thirds of judges to release a kill | Two thirds of judges to downgrade or restore | A new unanimous vote |

A **workflow** is one agent working on one purpose. A **conflict** is a call
refused by the mandate, the policy, the argument firewall or a cited law.

- **Each tier can serve equal tiers or below.** In a tool chain that also holds
  between the tools: a Hell tool's output can't be piped into a Hearth one, even
  by a Heaven agent.
- **Reaching too high is refused, but isn't a conflict.** It doesn't kill.
- **Reach only narrows.** Every tier passes the same checks first.
- **Some calls are refused everywhere:** those a cited law forbids, and those
  under a purpose a person suspended. Leaving out `XCP-Purpose` doesn't avoid
  either.
- **Tiers set no speed.** The ordinary rate limiter treats all three alike.
- **A kill stays in Hell.** It never reaches the agent's Hearth or Heaven work,
  so one bad call sent in another agent's name can't stop trusted work.
- **Purposes that expire or are overdue for review fall to Hell.** Heaven skips
  the call count but still expires.

## Set one up

```bash
python -m trust.purpose template > purposes.json      # then edit it
XCP_PURPOSE_KEY=0x… python -m trust.purpose sign purposes.json
python -m trust.purpose check purposes.json --signer 0xYourAddress

XCP_PURPOSES=purposes.json XCP_PURPOSE_SIGNERS=0xYourAddress \
XCP_JUDGES=0xA,0xB,0xC XCP_STANDING_STATE=/var/lib/xcp/standing.json …   # gateway
```

Keep the signing key with the person who sets the purpose. An agent that holds
it can write its own purposes. Judges must be at least three, and none may sign
purposes. No setting changes the kill switch.

Agents then name the purpose on each call: `XCP-Purpose: invoice-triage`.

## Place tools and agents

Point `XCP_REACH` at a file that says where each target stands:

```json
{
  "tool:search.*": "hell",
  "tool:ledger.read": "hearth",
  "tool:ledger.pay": "heaven",
  "agent:did:web:partner.example": "hearth"
}
```

Tools are written `tool:server.tool`, so server names can't contain a dot. The most
specific entry wins. **Anything not listed stands in Hearth**, so without this file
Hell can reach nothing and Heaven reaches no further than Hearth would.

To place catalog servers by how they authenticate, run
`xcp catalog --reach github,notion`. See
[tiers by authentication](https://github.com/AGI-Gateway/XCP/blob/main/connectors/README.md#tiers-by-authentication).

## What the record holds

| Field | Meaning | At the gateway |
|---|---|---|
| `statement`, `beneficiaries` | What the work is for and who it helps | Must be present |
| `agents` | Certificate footprints allowed to act for it | Others stand in Hell |
| `scopes` | What the purpose needs; `*` alone is not accepted | Anything else stands in Hell, even with a wider mandate |
| `metrics` | Each number optimised, what it stands for, and when to stop trusting it | Must be complete; the stop condition is for people to watch |
| `background.organisation`, `jurisdiction`, `accountable` | Who is behind the agent | Sent upstream |
| `background.laws` | Each law cited, why it applies, and scopes it `forbids` | Forbidden scopes are refused, even if also listed in `scopes` |
| `background.humanFallback` | How people do the work without the agent | Must be present |
| `notAfter`, `reviewAfterCalls` | At most 90 days, and a number of calls | Then Hell until a person signs again |

The tool receives `XCP-Agent-Background`: the tier and, for work with a purpose,
the organisation, jurisdiction, cited
laws, accountable role and record digest, taken from the signed record and not
from the agent. Don't put personal data in those fields.

## When the number and the purpose diverge

XCP can't see that happen. When a person does, they stop the whole workflow:

```bash
curl -X POST $GATEWAY/admin/purpose/suspend \
  -H "Authorization: Bearer $XCP_ADMIN_TOKEN" \
  -d '{"purpose": "invoice-triage", "reason": "3% of the sample misfiled"}'
```

## Judge a workflow

`GET /admin/standing` shows each workflow's tier and conflicts. Give every gateway
its own `XCP_GATEWAY_ID`, because a vote counts only at the gateway it names.

```bash
XCP_JUDGE_KEY=0x… python -m trust.standing vote case.json \
  --audience gw-1 --agent 0x… --purpose invoice-triage \
  --verdict heaven --reason "90 days without a conflict"
XCP_JUDGE_KEY=0x… python -m trust.standing vote case.json   # each other judge
curl -X POST $GATEWAY/v1/standing/judge -d @case.json
```

Verdicts are `hell`, `hearth`, `heaven` and `release`. A case lasts seven days,
and can't be reused after the workflow's standing changes.

## What this does not prove

- That the purpose is good, or that the agent sincerely pursues it.
- That the organisation exists, or that the cited laws are the right ones. The
  record shows that a trusted signer said so. This is not legal advice.
- **That a caller owns its fingerprint, unless the gateway ends TLS itself** (set
  `XCP_TLS_CERT`). Heaven always needs that, plus a certificate-bound OAuth token:
  see [Entra and OAuth](heaven.md).
- Each gateway keeps its own standing. Replicas don't share kills, votes or
  counts, and without `XCP_STANDING_STATE` a restart forgets them. Call counts
  always restart from zero.
- **That what comes back is safe.** A Heaven workflow may call a Hell tool, and
  should treat its answer as untrusted.
- A kill stops the next call, not one already sent to a tool.
- A relayed call is checked against the serving gateway's own register, so both
  gateways need the record. Without it, the call stands in Hell there.
