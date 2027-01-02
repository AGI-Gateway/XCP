"""
What each agent calls: one tool that only reads, and that needs a sign-in to answer.

Several names for one integration are tried in order, because vendors rename tools. Only
these are ever called. If a vendor lists none of them, or marks the one it lists as writing,
nothing is called, and the integration shows as reachable and no more.
"""
from __future__ import annotations

#: {integration: [(tool, arguments), ...]}. The same names as ops/run_gateway.py VENDORS.
PROBES: dict[str, list[tuple[str, dict]]] = {
    "airtable": [("ping", {}), ("list_bases", {}), ("search_bases", {"searchQuery": "xcp"})],
    "asana": [("get_me", {}), ("asana_get_user", {})],
    "atlassian": [("atlassianUserInfo", {}), ("getAccessibleAtlassianResources", {})],
    "aws": [("aws___list_regions", {}), ("aws___search_documentation", {"search_phrase": "regions"})],
    "cloudflare": [("whoami", {})],
    "dropbox": [("WhoAmI", {}), ("who_am_i", {})],
    "figma": [("whoami", {})],
    "github": [("get_me", {})],
    "google-workspace": [("list_recent_files", {"pageSize": 1}), ("search_files", {"pageSize": 1})],
    "hubspot": [("get_user_details", {})],
    "linear": [("ListTeams", {}), ("list_teams", {"limit": 1}), ("list_teams", {})],
    "notion": [("notion-get-users", {"page_size": 1}), ("notion-search", {"query": "xcp"})],
    "sentry": [("whoami", {})],
    "slack": [("slack_search_channels", {"query": "general", "limit": 1})],
    "square": [("get_service_info", {"service": "locations"})],
    "stripe": [("get_stripe_account_info", {}), ("search_stripe_documentation", {"question": "API keys"})],
}
#: The seventeenth agent looks at the gateways and needs no vendor.
GATEWAYS = "gateways"
AGENTS = [*PROBES, GATEWAYS]

#: Signs in with its own AWS role, so there is no key to store.
OWN_ROLE = "aws"
#: How a stored key is sent where a vendor wants something other than Bearer.
SCHEME = {"sentry": "Sentry-Bearer"}


def scopes(name: str) -> list[str]:
    return sorted({f"mcp:tools/{tool}" for tool, _ in PROBES.get(name, [])}) or ["mcp:tools/list"]
