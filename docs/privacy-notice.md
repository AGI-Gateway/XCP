---
title: Privacy notice
description: What the public gateways and xcp.one keep about you, for how long, and how to object.
---

# Privacy notice for the gateways and xcp.one

In force from 1 January 2027. It covers the gateways `eun1.xcp.one`, `use1.xcp.one`,
`usw1.xcp.one` and `xcp.agi-gateway.org`, and the directory at [xcp.one](https://xcp.one/).

**In short:** your internet address stays in our logs for 30 days. What your agent sends goes on
to the tool it called, and we keep it in two cases only. We keep a record of each call, without
its contents. Write to **xcp@agi-gateway.org** about any of it.

## Who is responsible

The **Safe Agentic Internet Foundation** ("we"). It is the name under which the maintainers of
the open-source project [XCP](https://github.com/AGI-Gateway/XCP) run these services. We don't
present it as a registered company or charity. The gateways name their operator as "AGI
Gateway", which is the same group.

Contact: **xcp@agi-gateway.org**

The [terms of use](terms.md) say what you may do with these services.

Other people's gateways have operators and rules of their own, also when xcp.one lists them.
This notice is not theirs.

## What the gateways keep

| What | Why | How long |
|---|---|---|
| **Your internet address**, with the time and the page or path you asked for | To run the service and find abuse | 30 days in the logs. In memory, for hourly limits, until a restart at the latest |
| **The identity you prove**, if you do: your domain, or your identifier at the provider, such as a repository's name at GitHub. Not the sign-in token | To let your agent into [Hearth](purpose.md), and to know whom to hold to account | 30 days in the logs |
| **Your purpose**, if you give one: what the work is for, your organisation, and who is accountable. Your identity is kept with it | Hearth needs it | One day. It is removed when the next one is recorded |
| **The journal**: when a call was made, to which tool, for which purpose, what was decided and how it ended. It names your agent by its certificate's fingerprint, and holds digests of the contents, not the contents | To show later what a gateway allowed, and that nobody changed the record | **No fixed limit yet.** It lasts as long as the gateway runs |
| **Counts and amounts** for limits, and a list of calls | To stop runaway agents | One day, and 30 days for the list |
| **Barred identities**, and why | To keep them out | Until we lift it |

Everything except the logs is copied once a day, and seven copies are kept. What is deleted
from a gateway is gone from its copies about a week later.

## What your agent sends

It passes through the gateway's memory to the tool and back. The gateway looks for text in the
answer that reads like instructions to your agent, and warns it. We keep contents in two cases:

- **Your agent sends an `Idempotency-Key`.** The answer is kept for a day, so that a retry gets
  the same one.
- **A call has to wait for a person's approval.** The call is kept for up to a day.

Your key for a tool is passed on and never stored.

**Send other people's personal data only if you are allowed to.** You decide why it is used, and
we would be handling it for you. That needs a contract, and we offer none for these public
gateways. If you need one, [run your own](self-serve.md).

## What xcp.one keeps

- **Your internet address:** 30 days in the logs, and in memory to limit how often one address
  may add a gateway.
- **Each listed gateway:** its domain and what it publishes about itself, such as its operator's
  name and location. **Anyone can read this.** A gateway that fails its checks for seven days is
  dropped. To leave sooner, write to us.
- **Names under xcp.one:** if your gateway is given one, it goes into the public logs of web
  certificates. Nobody can erase it there. An agent that uses such a name sends its first request
  to xcp.one, which sends it on and logs only the address and the path.

The health figures for integrations come from our own test agents, not from anyone's calls.

The page sets no cookies, runs no scripts and loads nothing from other sites.

## Who else gets it

- **Amazon Web Services** runs the servers for us. Its terms include the EU's
  [standard contractual clauses](https://aws.amazon.com/compliance/gdpr-center/).
- **The tool your agent calls:** Airtable, Asana, Atlassian, AWS, Cloudflare, Dropbox,
  Figma, GitHub, Google Drive (`google-workspace`), HubSpot, Linear, Notion, Sentry, Slack,
  Square or Stripe. It gets the call, your key for it, and your agent's number,
  fingerprint and tier. In Hearth it also gets the identity you proved, and the organisation,
  country, laws and accountable person in your purpose. Its own privacy terms apply from there.
- **Another gateway,** if your agent passes work on to it.
- **Authorities,** where the law obliges us.

We don't sell it or use it for advertising.

**Where it is:** `eun1` is in Sweden. `use1`, `usw1`, `xcp.agi-gateway.org` and xcp.one are in the
United States, so using them sends your data there. The tool you call may be somewhere else again.

## Our legal ground

Our legitimate interests, under Article 6(1)(f) of the GDPR: to run an open service safely, to
stop abuse, and to be able to show what a gateway allowed. You don't have to use these gateways.
Proving an identity is your choice too. Without one, your agent stands in Hell, the lowest tier.

## Your rights

**You can object at any time to our use of your data.** You can also ask for a copy, and ask us
to correct it, delete it or stop using it for a while. Write to **xcp@agi-gateway.org**. We
answer within a month.

- **Help us find it.** Send the fingerprint that `xcp join` printed, or your internet address and
  the time. We hold little that names you.
- **The journal has a limit.** One line can't be taken out without breaking the proof that the
  rest is whole.
- **Refusals are automatic.** A gateway allows or refuses a call by fixed rules, with no person
  involved. If you think it is wrong, write to us.

You can complain to [the data protection authority](https://www.edpb.europa.eu/about-edpb/our-members_en)
where you live or work.

## These pages

This documentation is a separate site. GitHub hosts it and Google serves its fonts, so both see
your internet address. The home page and [the federation page](federation.md) ask xcp.one for the
list of gateways, so xcp.one sees it too.

## Changes

We change this page when what we keep changes.
[Every earlier version](https://github.com/AGI-Gateway/XCP/commits/main/docs/privacy-notice.md)
stays public.
