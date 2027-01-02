"""
directory.guide — how to use a gateway and how to run one, said once for every reader.

The page, the Markdown, /llms.txt and the MCP tools all print these, so they cannot
come to say different things.
"""
from __future__ import annotations

SOURCE = "https://github.com/AGI-Gateway/XCP"
DOCS = SOURCE + "/blob/main/docs/"
#: The same documents as a website. Only this address forwards there, not the pages under it.
SITE = "https://agi-gateway.org/"

CERT = """# Point gw.example.org at this machine first. Ports 80 and 443 have to be open.
sudo certbot certonly --standalone -d gw.example.org"""

_RUN = """gateway --domain gw.example.org \\
  --cert /etc/letsencrypt/live/gw.example.org/fullchain.pem \\
  --key /etc/letsencrypt/live/gw.example.org/privkey.pem \\
  --open --list"""


def run_commands(directory: str) -> dict[str, tuple[str, str]]:
    """{package: (what it needs, commands)}"""
    at = "" if directory == "https://xcp.one" else f" {directory}"
    return {
        "pypi": ("Python 3.11 to 3.13.",
                 'python3 -m venv xcp && xcp/bin/pip install "agi-gateway-xcp[gateway]"\n'
                 f"sudo xcp/bin/xcp {_RUN}{at}"),
        "npm": ("Node.js 20 or later, and Docker: it runs the signed container image.",
                f"sudo npx --yes @agi-gateway/xcp {_RUN}{at} --detach"),
    }


RUN_NOTES = (
    "--open lets anyone in, to Hell. For your own agents only, use --agents-ca instead.",
    "--list adds the gateway here once it answers. Leave it out to stay unlisted.",
    "Back up node.key from the folder it names when it starts. It is the gateway's identity, and "
    "cannot be made again.",
    "Start it again after the certificate is renewed.",
)


#: A name is given before it has a certificate.
NAME_SOON = "That second address needs a few minutes before it works, for its certificate."


def join_commands(gateway: str) -> str:
    return ('pip install "agi-gateway-xcp[client]"\n'
            f"xcp join https://{gateway}")


JOIN_NOTES = (
    "That makes a key and gets a certificate for a day. No account, and nobody approves it.",
    "Point an MCP client that can show a certificate at https://GATEWAY/mcp.",
    "For a vendor's tools, send your own key for that vendor in XCP-Upstream-Credential and "
    "its name in XCP-Upstream-Audience. The gateway passes it on and does not keep it.",
)

TIERS = (
    ("Hell", "anyone", "Nothing. Any caller, with a certificate for a day."),
    ("Hearth", "verified", "Proof of a domain or a sign-in from a listed identity provider, and "
                           "a stated purpose."),
    ("Heaven", "trusted", "All of that, plus the agreement of its judges and a token bound to the certificate."),
)

MEANING = ("Listed means that the domain, its certificate and its signed identity belong together. "
           "It is not an endorsement. Operator, location and integrations are what each gateway "
           "says about itself.")
