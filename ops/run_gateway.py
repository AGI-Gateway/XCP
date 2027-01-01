"""
ops.run_gateway — one public gateway, from one command.

    pip install "agi-gateway-xcp[gateway]"
    xcp gateway --domain gw.example.org --cert fullchain.pem --key privkey.pem --open --list

Runs the production profile with the settings a public gateway needs, makes what has to
be made once (the node's identity, the admin token) and keeps it in one directory. The
npm package runs this same module inside the container image. Anything else is set with
the usual XCP_ variables, except what the production profile depends on.

--open lets anyone in, to Hell; docs/open-door.md says what that means. --list adds the
gateway to a public directory once it answers under its own name.

Status: XCP is a draft proposal.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Mapping, Optional

DIRECTORY = "https://xcp.one"
NETWORK = "use1.xcp.one,usw1.xcp.one,eun1.xcp.one"

#: Vendors whose own documentation gives these addresses, and where each stands. Callers
#: bring their own key. The same as deploy/aws/examples/public-gateway. A vendor with a
#: different address for each customer (connectors/catalog, self_hosted) cannot be here.
VENDORS = {
    "airtable": ("https://mcp.airtable.com/mcp", "hearth"),
    "asana": ("https://mcp.asana.com/v2/mcp", "hearth"),
    "atlassian": ("https://mcp.atlassian.com/v2/mcp", "hearth"),
    "aws": ("https://aws-mcp.us-east-1.api.aws/mcp", "hearth"),
    "cloudflare": ("https://mcp.cloudflare.com/mcp", "hearth"),
    "dropbox": ("https://mcp.dropbox.com/mcp", "hearth"),
    "figma": ("https://mcp.figma.com/mcp", "hearth"),
    "github": ("https://api.githubcopilot.com/mcp/", "hell"),
    "google-workspace": ("https://drivemcp.googleapis.com/mcp/v1", "hearth"),
    "hubspot": ("https://mcp.hubspot.com", "hearth"),
    "linear": ("https://mcp.linear.app/mcp", "hearth"),
    "notion": ("https://mcp.notion.com/mcp", "hearth"),
    "sentry": ("https://mcp.sentry.dev/mcp", "hearth"),
    "slack": ("https://mcp.slack.com/mcp", "hearth"),
    "square": ("https://mcp.squareup.com/mcp", "hearth"),
    "stripe": ("https://mcp.stripe.com", "hearth"),
}
PROVIDERS = {
    "https://token.actions.githubusercontent.com": "",
    "https://accounts.google.com": "",
    "https://*.auth0.com/": "",
    "https://*.okta.com/oauth2/default": "",
}
_HOST = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}")


class Wrong(ValueError):
    """Something only the person running this can put right."""


def _once(path: Path, make) -> str:
    """A secret made the first time and read after that. An unreadable one is never remade."""
    try:
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(make())
    except FileExistsError:
        pass
    said = path.read_text(encoding="utf-8").strip()
    if not said:
        raise Wrong(f"{path} is empty. Restore it from your backup, or delete it to start "
                    "again as a new node")
    return said


def _new_key() -> str:
    from federation.identity import NodeIdentity
    return NodeIdentity.generate().private_key


def settings(a: argparse.Namespace, env: Mapping[str, str]) -> dict[str, str]:
    """The gateway's environment. Makes the state directory and what is in it."""
    domain = a.domain.strip().lower().rstrip(".")
    if not _HOST.fullmatch(domain):
        raise Wrong(f"{a.domain!r} is not a public domain name, such as gw.example.org")
    for f in (a.cert, a.key, *([a.agents_ca] if a.agents_ca else [])):
        if not os.access(f, os.R_OK):
            raise Wrong(f"{f} cannot be read")
    if not a.open and not a.agents_ca:
        raise Wrong("say who may come in: --open for anyone, --agents-ca FILE for agents "
                    "your own authority signed, or both")
    if a.agents_ca and not a.open and not env.get("XCP_MANDATE_SIGNERS"):
        raise Wrong("--agents-ca needs XCP_MANDATE_SIGNERS: the addresses that may sign "
                    "your agents' mandates")
    names = [v for v in a.vendors.split(",") if v]
    unknown = sorted(set(names) - set(VENDORS))
    if unknown:
        raise Wrong(f"no such vendor: {', '.join(unknown)}. There are {', '.join(VENDORS)}. "
                    "Others go in XCP_UPSTREAMS")
    state = Path(a.state).expanduser() if a.state else Path.home() / ".xcp" / "gateway" / domain
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    reach = state / "reach.json"
    if not reach.exists():
        reach.write_text(json.dumps({f"tool:{v}.*": VENDORS[v][1] for v in names}, indent=2) + "\n")
    out = {
        # Yours to change, with the variable of the same name.
        "XCP_NODE_OPERATOR": a.operator or domain,
        "XCP_SEED_PEERS": a.peers,
        "XCP_REACH": str(reach),
        "XCP_UPSTREAMS": json.dumps({v: VENDORS[v][0] for v in names}),
        "XCP_UPSTREAM_AUTH": json.dumps({v: "bearer" for v in names}),
        **({"XCP_IDENTITY_PROVIDERS": json.dumps(PROVIDERS)} if a.open else {}),
        **env,
        # What the production profile and this gateway's identity depend on.
        "XCP_PROFILE": "production", "XCP_POSTURE": "enforce", "XCP_SECURITY": "1",
        "XCP_RATE_LIMIT": "1", "XCP_LIMIT_FAIL_OPEN": "0", "XCP_ALLOW_INSECURE_PEERS": "0",
        "XCP_REGISTRAR": "mtls", "XCP_NODE_DOMAIN": domain, "XCP_NODE_URL": f"https://{domain}",
        "XCP_GATEWAY_ID": domain, "XCP_TLS_CERT": str(a.cert), "XCP_TLS_KEY": str(a.key),
        "XCP_NODE_KEY": _once(state / "node.key", _new_key),
        "XCP_ADMIN_TOKEN": _once(state / "admin.token", lambda: secrets.token_hex(32)),
        "XCP_NODE_BINDINGS": str(state / "bindings.json"),
        "XCP_JOURNAL": str(state / "journal.jsonl"), "XCP_BRAKES_DB": str(state / "brakes.db"),
        "XCP_STANDING_STATE": str(state / "standing.json"),
    }
    if a.agents_ca:
        out["XCP_CLIENT_CA_BUNDLE"] = str(a.agents_ca)
    if a.open:
        from trust.door import prepare
        out["XCP_OPEN_DOOR"] = str(state / "open")
        out["XCP_CLIENT_CA_BUNDLE"] = prepare(out["XCP_OPEN_DOOR"], str(a.agents_ca or ""))
    return out


def command(a: argparse.Namespace, env: Mapping[str, str]) -> list[str]:
    return [sys.executable, "-m", "uvicorn", "core.gateway.xcp_gateway:app",
            "--host", a.host, "--port", str(a.port), "--workers", "1",
            "--http", "core.gateway.tls:PeerCertProtocol", "--loop", "core.gateway.tls:new_loop",
            "--ssl-certfile", env["XCP_TLS_CERT"], "--ssl-keyfile", env["XCP_TLS_KEY"],
            "--ssl-ca-certs", env["XCP_CLIENT_CA_BUNDLE"], "--ssl-cert-reqs", "1"]


def announce(domain: str, directory: str, tries: int = 60, wait: float = 5.0) -> bool:
    """List the gateway once it answers under its own name, as everyone else will see it."""
    for _ in range(tries):
        try:
            with urllib.request.urlopen(f"https://{domain}/health", timeout=10) as r:
                if r.status == 200:
                    break
        except OSError:
            pass
        time.sleep(wait)
    else:
        print(f"[xcp] not listed: https://{domain} does not answer from here. Check its DNS, "
              "port 443 and certificate, then start again", flush=True)
        return False
    req = urllib.request.Request(f"{directory}/v1/nodes", json.dumps({"domain": domain}).encode(),
                                 {"Content-Type": "application/json", "User-Agent": "xcp-gateway"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            node = json.load(r).get("node") or {}
        also = f", also at {node['address']}" if node.get("address") else ""
        print(f"[xcp] listed at {directory}{also}", flush=True)
        return True
    except urllib.error.HTTPError as e:
        try:
            why = json.load(e).get("error", "")
        except ValueError:
            why = ""
        print(f"[xcp] {directory} did not list it ({e.code}): {why}", flush=True)
    except (OSError, ValueError) as e:
        print(f"[xcp] {directory} could not be asked: {e}", flush=True)
    return False


def add_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("--domain", required=True, help="the gateway's public name, such as gw.example.org")
    p.add_argument("--cert", required=True, help="its certificate, with the chain (PEM)")
    p.add_argument("--key", required=True, help="the certificate's key (PEM)")
    p.add_argument("--open", action="store_true", help="let anyone in, to Hell (docs/open-door.md)")
    p.add_argument("--agents-ca", help="the authority that signs your own agents' certificates (PEM)")
    p.add_argument("--list", nargs="?", const=DIRECTORY, default="", metavar="URL",
                   help=f"add it to a public directory once it answers (default {DIRECTORY})")
    p.add_argument("--operator", default="", help="who runs it, as others will see it")
    p.add_argument("--vendors", default=",".join(VENDORS),
                   help="vendors' own tool servers to offer (default: all of %(default)s)")
    p.add_argument("--peers", default=NETWORK, help="gateways to introduce it to (default %(default)s)")
    p.add_argument("--state", help="where its identity and records are kept "
                                   "(default ~/.xcp/gateway/DOMAIN). Back it up")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=443, help="port to listen on (default 443)")


def run(a: argparse.Namespace) -> int:
    try:
        env = settings(a, os.environ)
    except ImportError as e:
        print(f'this needs: pip install "agi-gateway-xcp[gateway]" ({e})', file=sys.stderr)
        return 1
    except (Wrong, ValueError, OSError) as e:
        print(f"cannot start: {e}", file=sys.stderr)
        return 1
    root = str(Path(__file__).resolve().parent.parent)
    print(f"[xcp] https://{env['XCP_NODE_DOMAIN']}  state in {Path(env['XCP_JOURNAL']).parent} "
          "(back up node.key: it is this gateway's identity)", flush=True)
    if a.list:
        code = ("import sys; sys.path.insert(0, sys.argv[3]); from ops.run_gateway import announce; "
                "announce(sys.argv[1], sys.argv[2])")
        subprocess.Popen([sys.executable, "-c", code, env["XCP_NODE_DOMAIN"], a.list.rstrip("/"),
                          root],
                         env={k: v for k, v in env.items()
                              if k not in ("XCP_NODE_KEY", "XCP_ADMIN_TOKEN")})
    sys.stdout.flush()
    os.execvpe(sys.executable, [*command(a, env), "--app-dir", root], env)
    return 1                                            # not reached


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="xcp gateway", description="Run one public gateway.")
    add_arguments(p)
    return run(p.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
