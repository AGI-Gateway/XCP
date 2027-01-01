#!/usr/bin/env python3
"""
seed-catalog.py — regenerate the curated connector catalog.

Every entry carries a `verification` block stating how well the endpoint is
known. That is not bookkeeping: in a catalog agents route traffic from, an
unverified URL is worse than a missing one. Verification status therefore CAPS
the trust class (see connectors/loader.py), so an endpoint nobody has confirmed
can only ever be reached in observe mode.

    confirmed   vendor-documented endpoint, with a source
    community   third-party or community-run, not vendor-official
    unconfirmed vendor is known to host one; this exact URL is not verified
    self_hosted no address for everyone — each customer has one, or runs it: you supply the URL
"""
import pathlib, re, textwrap

OUT = pathlib.Path(__file__).resolve().parent.parent / "connectors" / "catalog"
CHECKED = "2027-01-01"

# id, name, vendor, url, auth, scopes, trust, min_tier, min_write, tags,
# status, source, tools, notes
E = [
 # the vendor's own documentation gives the address
 ("notion", "Notion", "Notion Labs",
  "https://mcp.notion.com/mcp",
  "oauth2_auth_code", [], "probed", "A0xH1", "A1xH1", ["productivity", "knowledge"],
  "confirmed", "https://developers.notion.com/guides/mcp/get-started-with-mcp",
  ["notion.search", "notion.fetch", "notion.create_pages", "notion.update_page"],
  "Official remote server. OAuth 2.1, or an MCP token that a workspace owner makes "
  "(Business and Enterprise plans). Point at mcp.notion.com rather than a third-party "
  "wrapper of the Notion API."),

 ("atlassian", "Atlassian (Jira, Confluence, JSM, Bitbucket)", "Atlassian",
  "https://mcp.atlassian.com/v2/mcp",
  "oauth2_auth_code", [], "probed", "A0xH1", "A1xH2", ["devtools", "itsm", "knowledge"],
  "confirmed", "https://developer.atlassian.com/cloud/rovo-mcp/guides/configuring-authentication-via-api-token/",
  ["jira.search_issues", "jira.create_issue", "confluence.search", "confluence.create_page"],
  "OAuth 2.1, a service account's API key as Bearer, or a personal API token as Basic "
  "(email:token in base64). An org admin has to allow API tokens. The legacy SSE "
  "endpoint (/v1/sse) stopped working on 30 June 2026 — Streamable HTTP only."),

 ("hubspot", "HubSpot", "HubSpot, Inc.",
  "https://mcp.hubspot.com",
  "oauth2_auth_code", [], "probed", "A0xH1", "A1xH2", ["crm", "sales"],
  "confirmed", "https://developers.hubspot.com/docs/apps/developer-platform/build-apps/integrate-with-the-remote-hubspot-mcp-server",
  ["hubspot.search_crm", "hubspot.get_contact", "hubspot.update_deal"],
  "OAuth 2.0 only, with an app of your own. Ask for read scopes unless the task "
  "genuinely needs writes."),

 ("github", "GitHub", "GitHub, Inc.",
  "https://api.githubcopilot.com/mcp/",
  "oauth2_auth_code", ["repo", "read:org", "workflow"], "probed", "A0xH0", "A1xH1", ["devtools", "scm"],
  "confirmed", "https://github.com/github/github-mcp-server",
  ["github.search", "github.read_file", "github.create_issue", "github.create_pull_request"],
  "Prefer a GitHub App with short-lived installation tokens over a classic PAT with "
  "broad scopes. OAuth tokens do not expire by default."),

 ("stripe", "Stripe", "Stripe, Inc.",
  "https://mcp.stripe.com",
  "api_key", [], "probed", "A2xH2", "A2xH2", ["payments", "financial"],
  "confirmed", "https://docs.stripe.com/mcp",
  ["stripe.list_customers", "stripe.create_refund"],
  "Money-moving. OAuth, or an agent API key with the fewest permissions. From 11 "
  "January 2027 Stripe takes no other kind of key here. Require A2xH2 for every call, "
  "and pair with a receipt obligation."),

 ("slack", "Slack", "Slack Technologies",
  "https://mcp.slack.com/mcp",
  "oauth2_auth_code", ["channels:read", "chat:write", "search:read"], "probed", "A0xH1", "A1xH1", ["communication"],
  "confirmed", "https://docs.slack.dev/ai/slack-mcp-server/",
  ["slack.search", "slack.post_message"],
  "Takes a user token of a registered Slack app, and only of an internal app or one in "
  "Slack's Marketplace. Verify inbound webhooks with the signing secret (HMAC over "
  "timestamp + body) and reject anything older than five minutes."),

 ("linear", "Linear", "Linear Orbit, Inc.",
  "https://mcp.linear.app/mcp",
  "oauth2_auth_code", [], "probed", "A0xH1", "A1xH1", ["devtools", "project"],
  "confirmed", "https://linear.app/docs/mcp",
  ["linear.search_issues", "linear.create_issue"],
  "OAuth or an API key, both as Bearer. https://mcp.linear.app/mcp/readonly offers only "
  "the tools that read."),

 ("sentry", "Sentry", "Functional Software, Inc.",
  "https://mcp.sentry.dev/mcp",
  "oauth2_auth_code", [], "probed", "A0xH1", "A1xH1", ["monitoring", "devtools"],
  "confirmed", "https://github.com/getsentry/sentry-mcp",
  ["sentry.search_issues", "sentry.get_event"],
  "OAuth as Bearer. A user auth token needs the scheme Sentry-Bearer instead."),

 ("asana", "Asana", "Asana, Inc.",
  "https://mcp.asana.com/v2/mcp",
  "oauth2_auth_code", [], "probed", "A0xH1", "A1xH1", ["project", "productivity"],
  "confirmed", "https://developers.asana.com/docs/integrating-with-asanas-mcp-server",
  ["asana.search_tasks", "asana.create_task"],
  "OAuth only, with an app registered as an MCP app. Its tokens work here and not on "
  "Asana's API."),

 ("cloudflare", "Cloudflare", "Cloudflare, Inc.",
  "https://mcp.cloudflare.com/mcp",
  "oauth2_auth_code", [], "probed", "A1xH2", "A2xH2", ["cloud", "infrastructure"],
  "confirmed", "https://developers.cloudflare.com/agents/model-context-protocol/cloudflare/servers-for-cloudflare/",
  ["cloudflare.list_zones", "cloudflare.purge_cache"],
  "OAuth or an API token as Bearer. Infrastructure control plane — a mutating call can "
  "take a site offline."),

 ("aws", "Amazon Web Services", "Amazon.com, Inc.",
  "https://aws-mcp.us-east-1.api.aws/mcp",
  "oauth2_client_creds", [], "probed", "A1xH2", "A2xH2", ["cloud", "infrastructure"],
  "confirmed", "https://docs.aws.amazon.com/agent-toolkit/latest/userguide/oauth-authentication.html",
  ["aws.describe_resources", "aws.invoke_operation"],
  "An OAuth token from AWS Sign-in, for an hour at most; a workload gets one with its "
  "own role. It fronts 15,000+ AWS API operations. That is an enormous blast radius: "
  "scope the IAM role hard and require A2xH2 for anything mutating."),

 ("figma", "Figma", "Figma, Inc.",
  "https://mcp.figma.com/mcp",
  "oauth2_auth_code", [], "probed", "A0xH1", "A1xH1", ["design"],
  "confirmed", "https://developers.figma.com/docs/figma-mcp-server/remote-server-installation",
  ["figma.get_file", "figma.list_components"],
  "OAuth only, and only for clients that Figma has listed in its MCP catalog."),

 ("airtable", "Airtable", "Formagrid, Inc.",
  "https://mcp.airtable.com/mcp",
  "oauth2_auth_code", [], "probed", "A0xH1", "A1xH1", ["database", "productivity"],
  "confirmed", "https://airtable.com/developers/agents/mcp/getting-started",
  ["airtable.list_records", "airtable.create_record"],
  "OAuth or a personal access token. Limit the token to the bases it needs."),

 ("square", "Square", "Block, Inc.",
  "https://mcp.squareup.com/mcp",
  "oauth2_auth_code", [], "probed", "A2xH2", "A2xH2", ["payments", "financial"],
  "confirmed", "https://developer.squareup.com/docs/mcp",
  ["square.list_payments", "square.create_refund"],
  "OAuth only, and only real accounts: no sandbox. Money-moving: A2xH2 for every call."),

 ("dropbox", "Dropbox", "Dropbox, Inc.",
  "https://mcp.dropbox.com/mcp",
  "oauth2_auth_code", [], "probed", "A0xH1", "A1xH1", ["storage"],
  "confirmed", "https://help.dropbox.com/integrations/connect-dropbox-mcp-server",
  ["dropbox.search", "dropbox.get_file"],
  "OAuth only, in beta. Clients that Dropbox doesn't know need an app of their own."),

 ("google-workspace", "Google Workspace (Drive)", "Google LLC",
  "https://drivemcp.googleapis.com/mcp/v1",
  "oauth2_auth_code", ["https://www.googleapis.com/auth/drive.readonly"], "probed", "A0xH1", "A1xH2", ["productivity", "storage", "email"],
  "confirmed", "https://developers.google.com/workspace/guides/configure-mcp-servers",
  ["gworkspace.drive_search", "gworkspace.calendar_create"],
  "This is Drive. Google has one server for each product: gmailmcp, calendarmcp, "
  "docsmcp and others, at the same path. Domain-wide delegation grants access to every "
  "user in the tenant — prefer per-user consent and readonly scopes."),

 # each customer has an address of its own
 ("salesforce", "Salesforce", "Salesforce, Inc.",
  "https://<server-address-from-your-org>",
  "oauth2_auth_code", ["api", "refresh_token"], "unknown", "A1xH2", "A2xH2", ["crm", "enterprise"],
  "self_hosted", "https://developer.salesforce.com/docs/platform/hosted-mcp-servers/guide/salesforce-mcp-server.html",
  ["salesforce.soql", "salesforce.update_record"],
  "Salesforce hosts it, and the address is on the server's page in your own org after "
  "you activate it. If you use the JWT bearer flow, the signing key is high-value — "
  "managed secret backend only, never the env backend."),

 ("shopify", "Shopify", "Shopify Inc.",
  "https://<your-store>/api/ucp/mcp",
  "oauth2_auth_code", [], "unknown", "A1xH1", "A2xH2", ["ecommerce", "financial"],
  "self_hosted", "https://shopify.dev/docs/apps/build/storefront-mcp/servers/storefront",
  ["shopify.search_products", "shopify.create_order"],
  "Each store has its own address. It replaced /api/mcp, and each request names an "
  "agent profile. Order and refund tools move money — treat writes as financial."),

 ("snowflake", "Snowflake", "Snowflake Inc.",
  "https://<your-account>.snowflakecomputing.com/api/v2/databases/<database>/schemas/<schema>/mcp-servers/<name>",
  "oauth2_auth_code", [], "unknown", "A1xH2", "A2xH2", ["data", "warehouse"],
  "self_hosted", "https://docs.snowflake.com/en/user-guide/snowflake-cortex/cortex-agents-mcp",
  ["snowflake.query", "snowflake.list_tables"],
  "Snowflake hosts it in your account, at an address of your own. OAuth or a "
  "programmatic access token as Bearer."),

 ("databricks", "Databricks", "Databricks, Inc.",
  "https://<your-workspace>.cloud.databricks.com/api/2.0/mcp/sql",
  "oauth2_client_creds", [], "unknown", "A1xH2", "A2xH2", ["data", "analytics"],
  "self_hosted", "https://docs.databricks.com/aws/en/agents/mcp-tools/managed-mcp",
  ["databricks.run_query", "databricks.list_catalogs"],
  "Databricks hosts it in your workspace. This is the SQL server; others are beside it. "
  "An admin has to switch on Managed MCP Servers."),

 ("zendesk", "Zendesk", "Zendesk, Inc.",
  "https://<your-subdomain>.zendesk.com/mcp",
  "oauth2_auth_code", [], "unknown", "A0xH1", "A1xH2", ["support", "itsm"],
  "self_hosted", "https://www.eesel.ai/blog/zendesk-mcp-server",
  ["zendesk.search_tickets", "zendesk.update_ticket"],
  "Zendesk's own server was in early access at the end of 2026. Copy the address from "
  "its Setup tab."),
]

TPL = """# Generated by scripts/seed-catalog.py — edit there, or add your own file.
# Nothing here is secret. Credentials are vault:// REFERENCES resolved at runtime.
id: {id}
name: {name}
vendor: {vendor}
description: {desc}

endpoint:
  url: {url}
  transport: streamable_http
  mcp_spec: "2026-07-28"

verification:
  status: {status}
  source: {source}
  checked: "{checked}"

auth:
  method: {auth}
  scopes: [{scopes}]
  secrets:
{secrets}
trust:
  class: {trust}
  min_tier: {min_tier}
  min_write_tier: {min_write}

scopes_exposed:
{scopes_exposed}
tags: [{tags}]
maintainer: anonymous
{notes}"""

def secret_lines(cid, auth):
    keys = {"oauth2_auth_code": ["client_id", "client_secret"],
            "oauth2_client_creds": ["client_id", "client_secret"],
            "oauth2_device": ["client_id"],
            "oidc": ["client_id", "client_secret"],
            "jwt_bearer": ["consumer_key", "private_key"],
            "api_key": ["api_key"], "hmac": ["signing_secret"], "none": []}
    ks = keys.get(auth, ["api_key"])
    backend = "hashicorp" if auth in ("api_key", "jwt_bearer") else "env"
    return "".join(f"    {k}: vault://{backend}/connectors/{cid}#{k}\n" for k in ks)

written = 0
for (cid, name, vendor, url, auth, scopes, trust, mn, mw, tags,
     status, source, tools, notes) in E:
    body = TPL.format(
        id=cid, name=name, vendor=vendor,
        desc=f"{name} via its Model Context Protocol endpoint.",
        url=url, status=status, source=source or '""', checked=CHECKED,
        auth=auth, scopes=", ".join(scopes),
        secrets=secret_lines(cid, auth),
        trust=trust, min_tier=mn, min_write=mw,
        scopes_exposed="".join(f"  - mcp:tools/{t}\n" for t in tools),
        tags=", ".join(tags),
        notes=("notes: >\n" + textwrap.indent(textwrap.fill(notes, 74), "  ") + "\n")
              if notes else "")
    # How long a token lasts is added to the file by hand (connectors/authtier.py). Keep it.
    path = OUT / f"{cid}.yaml"
    kept = re.search(r"^  method: .*\n((?:  (?:#|token_lifetime|lifetime_|certificate_bound).*\n)+)",
                     path.read_text(encoding="utf-8") if path.exists() else "", re.M)
    if kept:
        body = body.replace(f"  method: {auth}\n", f"  method: {auth}\n{kept[1]}", 1)
    path.write_text(body, encoding="utf-8")
    written += 1
print(f"wrote {written} catalog entries")
