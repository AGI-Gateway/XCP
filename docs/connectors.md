# Connectors — the global MCP catalog

Two halves, because a global catalog cannot be a folder of hand-written YAML:

| | what it is | size |
|---|---|---|
| `catalog/*.yaml` | curated, verified, promotable | dozens |
| `snapshot/servers.json` | long tail: awesome-lists, npm **and public API specs** | **9,555** |
| `sources.py` | live crawl of upstreams and peer nodes | unbounded |

## Promotion is always local

**The shipped catalog never claims `attested` or `contracted`.** Those describe an
operator's relationship with a vendor — a signed manifest they pinned, a contract
they hold — not a property of the vendor that a public catalog can assert on
their behalf.

## Ingestion at scale

```python
from connectors import GlobalCatalog, Source, SourceKind

cat = GlobalCatalog()
cat.load_curated()                                    # verified core
cat.ingest_url(Source(id="mcp-registry", kind=SourceKind.OFFICIAL,
                      url="https://registry.modelcontextprotocol.io/v0/servers"))
cat.apply_to_firewall(fw)                             # graded, no per-server code
cat.route("mcp:tools/search")                         # verified endpoints first
peer_doc = cat.export()                               # publish for peers
```

Sources: the official MCP Registry, any domain's `/.well-known/ai-catalog.json`,
community aggregators, other XCP nodes via [federation](agentic-internet.md),
and imported scan output. **None is required and none is operated by this
project** — a node that crawls nothing still works with what it curated.

Safety: every fetch passes `xcpsec.argfirewall.ssrf_guard`, documents are
size-capped at 5 MB, curated entries always win over crawled ones, and **nothing
ingested can set its own trust class** — a remote document asserting it is
trusted is ignored.

## Navigating 9,576 entries

```bash
xcp catalog                     # headline counts
xcp catalog --categories        # every category, with counts
xcp catalog --category dev-tools --kind routable
xcp catalog --search stripe
```

### Two axes, and you need both

**Axis 1 — can I reach it today?**

| kind | meaning | count |
|---|---|---:|
| `routable` | an **MCP** endpoint. An agent connects now. | **158** |
| `wrappable` | a public API with a spec. Reachable over the internet, but it speaks **REST, not MCP** — one `xcp wrap` from routable. | **2,528** |
| `installable` | a package. Nothing to connect to until an operator runs it. | **6,869** |

!!! warning "Why `wrappable` is not counted as routable"
    A public REST API is demonstrably online, so it is tempting to call it
    routable. It is not: an MCP agent cannot connect to `https://api.stripe.com/v1`.
    Marking it routable would make the Trust Firewall send agent traffic to an
    endpoint where every call fails.

    Both `wrappable` and `installable` become routable the same way — **an
    operator deploys something, and it is routable at their URL, not the
    vendor's.** That is the federation property again: XCP does not host the long
    tail.

```bash
xcp catalog --kind wrappable            # browse public APIs
xcp wrap stripe                         # generate a deployable MCP server
uvicorn mcp_stripe:app --port 9100       # now it is routable, at your host
```

The generator reads an OpenAPI 3.x document and emits **one MCP tool per API
operation**, with input schemas derived from the spec's parameters and request
bodies. Credentials resolve through `vault://` references — a generated wrapper
contains no secret, and there is a test asserting it. `DELETE` operations are
excluded unless you pass `--include-destructive`.

### Who owns the credential

The difference between a wrapper you self-host and one you can safely host **for
other people**:

```bash
xcp wrap stripe                              # operator: your key, from your vault
xcp wrap stripe --credential-source session  # session: the caller's key, per request
```

| mode | whose key | stores it? | use for |
|---|---|---|---|
| `operator` | yours, from your vault | no — resolved at call time | self-hosting an API you already pay for |
| `session` | **the caller's**, in `XCP-Upstream-Credential` | **never** | multi-tenant hosting |
| `none` | — | — | genuinely public APIs |

In `session` mode the wrapper refuses in two situations that matter more than the
happy path:

- **an unverified request** cannot present a credential at all, or anyone could
  post one directly and bypass the trust layer;
- **a caller who supplies none fails**, rather than falling back to the
  operator's key. Silently spending the host's money under the host's liability
  is the exact failure this mode exists to prevent.

An unrecognised mode raises rather than picking a default — it fails closed.

!!! warning "What session mode does and does not give you"
    It means the wrapper never **stores** the caller's credential, and the
    operator is not the system of record for it. The credential still transits
    the wrapper's memory to make the upstream call — that is unavoidable for any
    proxy and this is not zero-knowledge. What changes is custody and liability,
    which is what makes hosting at scale defensible.

The gateway forwards `XCP-Upstream-Credential` to the upstream and never logs,
caches or inspects it.

**A vendor's own MCP server** doesn't read that header. Name it in `XCP_UPSTREAM_AUTH`, and
the gateway sends the caller's key as `Authorization: Bearer` instead:

```bash
XCP_UPSTREAMS='{"github": "https://api.githubcopilot.com/mcp/"}' \
XCP_UPSTREAM_AUTH='{"github": "bearer"}'
```

It emits a readable file rather than proxying, deliberately: a generated wrapper
you cannot inspect is a supply-chain problem wearing a convenience costume.

**Axis 2 — should I believe it?**

| verification | meaning | max trust class |
|---|---|---|
| `confirmed` | vendor-documented, source cited | `contracted` |
| `community` | third-party, not vendor-official | `probed` |
| `unconfirmed` | vendor hosts one; this URL unverified | `unknown` |
| `self_hosted` | no official remote; you supply the host | `unknown` |

Everything harvested lands at `unconfirmed` / `unknown`, which the Trust Firewall
treats as observe-only, sandboxed, nothing binding. **Category tells you what a
server claims to do. Only verification tells you whether to believe it.**

### By category

<!-- categories:start -->
| category | covers | total | routable | wrappable | installable |
|---|---|---:|---:|---:|---:|
| `cloud-infra` | Cloud platforms, containers, IaC and deployment | 1,378 | 7 | 1,051 | 320 |
| `dev-tools` | Coding, version control, CI, testing and developer documentation | 1,055 | 7 | 114 | 934 |
| `finance-payments` | Payments, banking, markets, accounting and crypto | 790 | 32 | 125 | 633 |
| `media-design` | Images, audio, video, 3D, PDF and design tools | 442 | 10 | 51 | 381 |
| `ai-agents` | Models, prompts, agent frameworks and orchestration | 435 | 7 | 10 | 418 |
| `communication` | Chat, email, telephony and meetings | 428 | 4 | 123 | 301 |
| `productivity` | Notes, documents, tasks, projects and office files | 405 | 7 | 34 | 364 |
| `government-law` | Legislation, courts, public records and official statistics | 398 | 8 | 310 | 80 |
| `data-stores` | Databases, warehouses, vector stores and data pipelines | 387 | 6 | 38 | 343 |
| `security` | Security testing, compliance, secrets and identity | 356 | 7 | 51 | 298 |
| `knowledge-memory` | RAG, embeddings, knowledge graphs and agent memory | 263 | 5 | 4 | 254 |
| `mcp-tooling` | Gateways, proxies, frameworks, registries and tests for MCP itself | 250 | 8 | 11 | 231 |
| `browsing-scraping` | Browsers, crawlers, scrapers and web fetch | 229 | 3 | 11 | 215 |
| `system-control` | Shells, SSH, files, desktops and mobile devices | 216 | 6 | 10 | 200 |
| `social-media` | Social networks, publishing and creators | 205 | 9 | 20 | 176 |
| `search-web` | Search engines, news and general lookup | 189 | 3 | 30 | 156 |
| `crm-sales` | CRM, marketing, advertising and customer support | 183 | 8 | 37 | 138 |
| `entertainment-sport` | Music, film, books, streaming, sport and events | 172 | 3 | 78 | 91 |
| `ecommerce` | Storefronts, orders, inventory and marketplaces | 170 | 3 | 101 | 66 |
| `observability` | Monitoring, logging, tracing and incident response | 160 | 5 | 8 | 147 |
| `travel-transport` | Flights, hotels, trips, transit and shipping | 136 | 9 | 72 | 55 |
| `science-research` | Papers, biology, chemistry, mathematics and scientific computing | 130 | 1 | 7 | 122 |
| `websites-cms` | Content management, site builders and SEO | 127 | 1 | 15 | 111 |
| `location-weather` | Maps, geospatial data and weather | 119 | 7 | 46 | 66 |
| `business-operations` | ERP, HR, procurement, contracts and back-office systems | 117 | 3 | 9 | 105 |
| `analytics-bi` | Product analytics, dashboards and business intelligence | 111 | 1 | 17 | 93 |
| `iot-industry` | Smart home, devices, robotics, energy and industry | 100 | 1 | 21 | 78 |
| `gaming` | Games, engines and virtual worlds | 91 | 1 | 10 | 80 |
| `automation-integration` | Workflow automation, event streams and app integration | 87 | 0 | 24 | 63 |
| `health` | Medicine, clinical data, fitness and wearables | 87 | 2 | 6 | 79 |
| `networking` | DNS, domains, VPNs, routers and network equipment | 86 | 1 | 24 | 61 |
| `utilities` | Time, calculators, converters, short links and random values | 61 | 1 | 10 | 50 |
| `language` | Translation, dictionaries and language analysis | 56 | 0 | 36 | 20 |
| `lifestyle` | Food, home, family, faith and astrology | 51 | 3 | 2 | 46 |
| `education` | Courses, classrooms and study tools | 38 | 0 | 7 | 31 |
| `other` | Everything not yet classified | 68 | 0 | 5 | 63 |
<!-- categories:end -->

Routable includes the 21 curated services. Each entry gets one category.

**How an entry is placed.** Product names and the words of a field add to a
category's score, and the highest score wins. Whole words only. The entry's own name
counts for more than its description. Entries that say no more than "MCP server for
X" are placed by the keywords X's publisher gave in the npm registry or its
repository. The rules are in
[`connectors/taxonomy.py`](https://github.com/AGI-Gateway/XCP/blob/main/connectors/taxonomy.py), and
`python scripts/classify-catalog.py` applies them.

**How often it is right.** About nine times in ten. We read 394 entries drawn at
random and found 38 in the wrong place. The authors of the rules did the reading, so
take it as an estimate. If you find a mistake, the fix is usually one word in the
rules.

What is still in `other` says too little about itself for anyone to place it.

### Services with the most connectors

<!-- services:start -->
| category | services, and how many connectors name them |
|---|---|
| `cloud-infra` | Azure 672 · AWS 280 · Kubernetes 12 · Docker 11 · VMware 9 · Aliyun 8 · Google Cloud 7 · Harness 7 |
| `dev-tools` | GitHub 39 · Jira 24 · GitLab 15 · Bitbucket 11 · Caffeine AI 8 · GraphQL 8 · npm 7 · Redmine 6 |
| `finance-payments` | Kukapay 55 · Adyen 25 · x402 16 · Mastercard 15 · Xero 10 · Binance 7 · Solana 6 · Open Banking 5 |
| `media-design` | Figma 12 · Mermaid 8 · ElevenLabs 5 · Unsplash 5 · Blender 3 · Canvas 3 · FFmpeg 3 · LottieFiles 3 |
| `ai-agents` | Gemini 10 · DeepSeek 8 · Ollama 6 · OpenAI 6 · Kimi 5 · OpenRouter 5 · OpenClaw 3 · AIGNE 2 |
| `communication` | Twilio 46 · Nexmo 19 · Slack 14 · Gmail 10 · WhatsApp 10 · Telegram 9 · Google Calendar 8 · Discord 6 |
| `productivity` | Notion 13 · Obsidian 13 · Google Workspace 9 · Todoist 8 · Trello 8 · Apple Notes 7 · Confluence 7 · TickTick 6 |
| `government-law` | API Setu (India) 181 · Interzoid 18 · Parliament 11 · US EPA 8 · FEC 2 · GOV.UK 2 · KRS 2 · World Bank 2 |
| `data-stores` | MySQL 15 · Postgres 12 · Firebase 11 · SQLite 11 · BigQuery 7 · MSSQL 7 · Supabase 7 · Airflow 6 |
| `security` | Transcend 11 · Keycloak 4 · Okta 3 · Thales 3 · 1Password 2 · OSV 2 · Semgrep 2 · Shodan 2 |
| `knowledge-memory` | Engram 8 · Graphlit 2 · Inkeep 2 · LlamaCloud 2 · LlamaIndex 2 · Mem0 2 · Memvid 2 · NotebookLM 2 |
| `mcp-tooling` | Postman 5 · Glama 2 · Plugged.in 2 · Toolhive 2 |
| `browsing-scraping` | Playwright 10 · Puppeteer 8 · Import.io 5 · Selenium 4 · Apify 3 · Browser Use 3 · Firecrawl 3 · Bright Data 2 |
| `system-control` | SSH 21 · Android 11 · Apple Shortcuts 5 · Screenpipe 3 · tmux 3 · ADB 2 · Bash 2 · Desktopcommander 2 |
| `social-media` | YouTube 16 · Reddit 8 · LinkedIn 6 · Luminarylane 6 · Twitter 5 · Bluesky 4 · Instagram 4 · Bilibili 3 |
| `search-web` | NYTimes 11 · SearXNG 11 · Yandex 9 · DuckDuckGo 7 · Tavily 4 · Wikipedia 4 · Exa 3 · Perplexity 3 |
| `crm-sales` | HubSpot 15 · Salesforce 14 · Zendesk 5 · Facebook Ads 3 · Freshdesk 3 · Meta Ads 3 · AdMob 2 · AdSense 2 |
| `entertainment-sport` | SportsDataIO 35 · Spotify 10 · NBA 8 · MLB 7 · NFL 6 · NPR 5 · BBC 4 · NHL 4 |
| `ecommerce` | VTEX 33 · eBay 26 · Shopify 6 · Walmart 4 · WooCommerce 3 · Commercetools 2 · Content API for Shopping 2 |
| `observability` | Datadog 7 · Sentry 6 · Langfuse 5 · VictoriaMetrics 5 · Grafana 4 · Axiom 3 · Dynatrace 3 · Prometheus 3 |
| `travel-transport` | Amadeus 32 · Deutsche Bahn 6 · Airbnb 2 · Hetras 2 · Lufthansa 2 · Variflight 2 |
| `science-research` | arXiv 5 · Wolfram Alpha 4 · PubMed 3 · Google Scholar 2 · Kaggle 2 · LaTeX 2 · MATLAB 2 · NASA 2 |
| `websites-cms` | Google Search Console 7 · WordPress 6 · Substack 4 · Contentful 3 · PageSpeed 3 · Umbraco 3 · Webflow 3 · AEM 2 |
| `location-weather` | TomTom 5 · IP2Location 3 · ArcGIS 2 |
| `business-operations` | Odoo 4 · SAP 3 · Toggl 3 · Personio 2 · ServiceNow 2 |
| `analytics-bi` | Power BI 6 · Google Analytics 5 · Amplitude 2 · GrowthBook 2 · JMeter 2 · LaunchDarkly 2 · Metabase 2 · Redash 2 |
| `iot-industry` | Siemens 3 · Node-RED 2 · OPC UA 2 · Opto 22 2 · Plugwise 2 · ioBroker 2 |
| `gaming` | Godot 9 · Unity 8 · Steam 3 · Unreal 3 · Chess 2 · Roblox 2 · TapTap 2 |
| `health` | Strava 6 · WHOOP 5 · Garmin 4 · Apple Health 3 · Oura 3 · DICOM 2 · FHIR 2 · Fitbit 2 |
| `automation-integration` | Apideck 15 · n8n 10 · Kafka 4 · RabbitMQ 3 · Flowcore 2 · Pub/Sub 2 |
| `networking` | GoDaddy 9 · NetBox 3 · Cisco 2 · OPNsense 2 · Tailscale 2 · UniFi 2 · WHOIS 2 |
| `utilities` | QRCode 2 |
| `language` | DeepL 2 |
| `lifestyle` | Bazi 4 · Mealie 3 |
| `education` | Anki 7 · Brightspace 2 · Classroom 2 · LeetCode 2 |
<!-- services:end -->

Counted by name, so forks of a connector and rivals to it each count, and an API with
several parts counts once for each part.

### Where the routable ones actually are

<!-- routable:start -->
Only **158 of the 9,555** harvested entries are endpoints an agent can connect to today. With the curated services, the most are in `finance-payments` (32), `media-design` (10), `social-media` (9). There are none in `education`, `automation-integration`, `language`. That is the real shape of the ecosystem: a handful of hosted services and a very long tail of packages.
<!-- routable:end -->

## Tiers by authentication

`xcp catalog --auth-tiers` places every entry in one of the
[three tiers](https://github.com/AGI-Gateway/XCP/blob/main/docs/purpose.md) by how
it authenticates:

| Tier | Method | Curated | Wrappable | Routable | Installable |
|---|---|---:|---:|---:|---:|
| **Heaven** | OAuth token bound to the client's certificate (mTLS) | 0 | 0 | 0 | 0 |
| **Hearth** | OAuth bearer token that expires within a day | 15 | 955 | 0 | 0 |
| **Hell** | API key, password, or a token that lasts longer than a day | 6 | 623 | 0 | 0 |
| *Undetermined* | No evidence either way | 0 | 950 | 158 | 6,869 |

- **OAuth alone doesn't earn Hearth.** GitHub OAuth-app and Slack tokens don't
  expire by default, Figma's last 90 days, and Square's and Sentry's 30. They stand
  in Hell with Stripe's API key until you configure short-lived tokens.
- **Confirmed or declared.** Of the 15 curated Hearth entries, 12 have a documented
  short lifetime. The other three, and all 955 wrappable ones, declare OAuth without
  saying how long a token lasts.
- **The weakest accepted method counts** where a spec lists several.
- **Undetermined is never guessed.** The gateway treats it as Hearth.

Curated evidence is in each `connectors/catalog/*.yaml` file. Wrappable entries come
from their published OpenAPI documents. To ask the 158 live servers, run
`python scripts/build-auth-tiers.py --probe` from a network that can reach them.

### Use it on a gateway

```bash
xcp catalog --reach github,notion,stripe=payments > reach.json   # then XCP_REACH=reach.json
```

**A tier grades the credential, not the danger.** Hell is the tier penitent agents
*can* reach, so an API-key server placed there is open to the least trusted callers.
`--reach` therefore keeps servers that touch money, machines or people's records in
Hearth even when their credential is weak, and those in `other` too. `--open-sensitive` turns that off.

## The curated core — 21 verified services

Every row links to the vendor's own MCP or API documentation. Tools listed are
the scopes each connector declares; a live probe fills in the full list.

| service | category | verification | endpoint | auth | tools |
|---|---|---|---|---|---|
| [Amazon Web Services](https://docs.aws.amazon.com/agent-toolkit/latest/userguide/oauth-authentication.html) | `cloud-infra` | **confirmed** | `https://aws-mcp.us-east-1.api.aws/mcp` | oauth2_client_creds | `aws.describe_resources`, `aws.invoke_operation` |
| [Cloudflare](https://developers.cloudflare.com/agents/model-context-protocol/cloudflare/servers-for-cloudflare/) | `cloud-infra` | **confirmed** | `https://mcp.cloudflare.com/mcp` | oauth2_auth_code | `cloudflare.list_zones`, `cloudflare.purge_cache` |
| [Slack](https://docs.slack.dev/ai/slack-mcp-server/) | `communication` | **confirmed** | `https://mcp.slack.com/mcp` | oauth2_auth_code | `slack.search`, `slack.post_message` |
| [HubSpot](https://developers.hubspot.com/docs/apps/developer-platform/build-apps/integrate-with-the-remote-hubspot-mcp-server) | `crm-sales` | **confirmed** | `https://mcp.hubspot.com` | oauth2_auth_code | `hubspot.search_crm`, `hubspot.get_contact`, `hubspot.update_deal` |
| [Salesforce](https://developer.salesforce.com/docs/platform/hosted-mcp-servers/guide/salesforce-mcp-server.html) | `crm-sales` | your own address | _one for each customer_ | oauth2_auth_code | `salesforce.soql`, `salesforce.update_record` |
| [Zendesk](https://developer.zendesk.com/api-reference/) | `crm-sales` | your own address | _one for each customer_ | oauth2_auth_code | `zendesk.search_tickets`, `zendesk.update_ticket` |
| [Airtable](https://airtable.com/developers/agents/mcp/getting-started) | `data-stores` | **confirmed** | `https://mcp.airtable.com/mcp` | oauth2_auth_code | `airtable.list_records`, `airtable.create_record` |
| [Databricks](https://docs.databricks.com/aws/en/agents/mcp-tools/managed-mcp) | `data-stores` | your own address | _one for each customer_ | oauth2_client_creds | `databricks.run_query`, `databricks.list_catalogs` |
| [Snowflake](https://docs.snowflake.com/en/user-guide/snowflake-cortex/cortex-agents-mcp) | `data-stores` | your own address | _one for each customer_ | oauth2_auth_code | `snowflake.query`, `snowflake.list_tables` |
| [Atlassian (Jira, Confluence, JSM, Bitbucket)](https://developer.atlassian.com/cloud/rovo-mcp/guides/configuring-authentication-via-api-token/) | `dev-tools` | **confirmed** | `https://mcp.atlassian.com/v2/mcp` | oauth2_auth_code | `jira.search_issues`, `jira.create_issue`, `confluence.search`, `confluence.create_page` |
| [GitHub](https://github.com/github/github-mcp-server) | `dev-tools` | **confirmed** | `https://api.githubcopilot.com/mcp/` | oauth2_auth_code | `github.search`, `github.read_file`, `github.create_issue`, `github.create_pull_request` |
| [Linear](https://linear.app/docs/mcp) | `dev-tools` | **confirmed** | `https://mcp.linear.app/mcp` | oauth2_auth_code | `linear.search_issues`, `linear.create_issue` |
| [Shopify](https://shopify.dev/docs/apps/build/storefront-mcp/servers/storefront) | `ecommerce` | your own address | _one for each customer_ | oauth2_auth_code | `shopify.search_products`, `shopify.create_order` |
| [Square](https://developer.squareup.com/docs/mcp) | `finance-payments` | **confirmed** | `https://mcp.squareup.com/mcp` | oauth2_auth_code | `square.list_payments`, `square.create_refund` |
| [Stripe](https://docs.stripe.com/mcp) | `finance-payments` | **confirmed** | `https://mcp.stripe.com` | api_key | `stripe.list_customers`, `stripe.create_refund` |
| [Dropbox](https://help.dropbox.com/integrations/connect-dropbox-mcp-server) | `productivity` | **confirmed** | `https://mcp.dropbox.com/mcp` | oauth2_auth_code | `dropbox.search`, `dropbox.get_file` |
| [Google Workspace (Drive)](https://developers.google.com/workspace/guides/configure-mcp-servers) | `productivity` | **confirmed** | `https://drivemcp.googleapis.com/mcp/v1` | oauth2_auth_code | `gworkspace.drive_search`, `gworkspace.calendar_create` |
| [Figma](https://developers.figma.com/docs/figma-mcp-server/remote-server-installation) | `media-design` | **confirmed** | `https://mcp.figma.com/mcp` | oauth2_auth_code | `figma.get_file`, `figma.list_components` |
| [Sentry](https://github.com/getsentry/sentry-mcp) | `observability` | **confirmed** | `https://mcp.sentry.dev/mcp` | oauth2_auth_code | `sentry.search_issues`, `sentry.get_event` |
| [Asana](https://developers.asana.com/docs/integrating-with-asanas-mcp-server) | `productivity` | **confirmed** | `https://mcp.asana.com/v2/mcp` | oauth2_auth_code | `asana.search_tasks`, `asana.create_task` |
| [Notion](https://developers.notion.com/guides/mcp/get-started-with-mcp) | `productivity` | **confirmed** | `https://mcp.notion.com/mcp` | oauth2_auth_code | `notion.search`, `notion.fetch`, `notion.create_pages`, `notion.update_page` |

## Reachability — what has actually been checked

| state | count | meaning |
|---|---:|---|
| `alive` | 1,051 | repository resolves, not archived |
| `archived` | 23 | still there, no longer maintained |
| `gone` | 26 | 404 — the artifact was removed |
| `unchecked` | 5,927 | not yet validated |
| `curated` | 21 | hand-verified core |

```bash
python scripts/validate-catalog.py --installable    # resolve packages and repos
python scripts/validate-catalog.py --routable       # probe live MCP endpoints
```

!!! warning "Routable probing needs open egress"
    `--routable` performs a real MCP `tools/list` call against each endpoint.
    Run it from a machine with unrestricted network access. Behind a filtering
    proxy every endpoint returns a transport error and the run records **false
    negatives**, which is worse for the catalog than having no data. The script
    checks a control host first and **refuses to write** if egress is blocked.

    The reachability figures above therefore cover *artifacts*, not live
    endpoints — the 158 routable endpoints have not been probed here.

# Per-service entries

Each external service gets a declarative file in [`catalog/`](https://github.com/AGI-Gateway/XCP/blob/main/connectors/catalog/). The file
says where the MCP endpoint is, how to authenticate, which trust class it sits
in, and which scopes it exposes.

**No file here contains a credential.** Every secret is a `vault://` reference
resolved at runtime — enforced at load time and by a build-breaking test.

## Layout

```
connectors/
├── README.md
├── loader.py              parse · validate · register
└── catalog/
    ├── _template.yaml     copy this to add a SaaS
    ├── github.yaml
    ├── google-workspace.yaml
    ├── slack.yaml
    ├── salesforce.yaml
    └── stripe.yaml
```

## Anatomy of an entry

```yaml
id: github
name: GitHub
endpoint:
  url: https://api.githubcopilot.com/mcp/
  transport: streamable_http        # streamable_http | stdio | websocket
  mcp_spec: "2026-07-28"
auth:
  method: oauth2_auth_code          # see the method table below
  scopes: [repo, read:org]
  secrets:                          # REFERENCES ONLY
    client_id:     vault://env/connectors/github#client_id
    client_secret: vault://env/connectors/github#client_secret
  resource_indicator: https://api.githubcopilot.com/mcp/   # RFC 8707
trust:
  class: attested                   # unknown | probed | attested | contracted
  min_tier: A0xH0                   # who may reach it at all
  min_write_tier: A1xH1             # who may mutate through it
scopes_exposed:
  - mcp:tools/github.search
tags: [devtools, scm]
```

`trust.class` feeds the [Trust Firewall](trust-firewall.md), which grades
reachability by caller tier × server class. `min_write_tier` is the connector's
own floor on top of that.

## Authentication methods

| `auth.method` | Use for | Secrets typically referenced |
|---|---|---|
| `oauth2_auth_code` | User-present delegated access (**PKCE required**) | `client_id`, `client_secret` |
| `oauth2_client_creds` | Service-to-service, no user | `client_id`, `client_secret` |
| `oauth2_device` | CLIs and input-constrained devices | `client_id` |
| `oidc` | Sign-in with an identity claim | `client_id`, `client_secret` |
| `jwt_bearer` | RFC 7523 assertion, no user interaction | `consumer_key`, `private_key` |
| `mtls` | XCP-native channel binding | client cert + key refs |
| `api_key` | Legacy services. **Discouraged** | `api_key` |
| `hmac` | Webhook / request verification | `signing_secret` |
| `none` | Genuinely public endpoints | — |

Full reference, including what to watch for with each: [vault](vault.md#authentication-methods).

## Using the catalog

```python
from connectors import load_catalog, register_all, required_secrets
from trustfirewall import TrustFirewall

load_catalog()                    # validates every file; raises on a bad entry
register_all(firewall=fw)         # into providers/ and the trust firewall
required_secrets()                # what an operator must provision
```

## Adding a SaaS

1. Copy `catalog/_template.yaml`.
2. Fill in the endpoint, auth method and exposed scopes.
3. Put secrets in **your** backend and reference them with `vault://`.
4. Start at `trust.class: unknown` — reachable in observe mode, sandboxed, output
   quarantined, nothing binding. Climb by probing, pinning a signed manifest, or
   contracting.

No approval step. Validation is the only gate.

## Rules the loader enforces

- Endpoint must be `https://` (or `stdio://` for local).
- Every secret must be a parseable `vault://` reference — a literal credential
  fails to load.
- `http_sse` transport is flagged as deprecated in MCP 2026-07-28.
- Duplicate connector ids are rejected.
- **A connector tagged `payments` or `financial` must require `A2` for writes.**
