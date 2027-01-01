"""
core.fastpath.launch — start the compiled gateway from the settings of the Python one.

    ROLE=fast ./entrypoint.sh        or        python -m core.fastpath.launch

The compiled gateway does what every tool call needs and not everything XCP can do.
Whatever is configured and would not be enforced stops it here, before it serves
anything: a control an operator believes is on is worse than none.

One parser reads each policy, one module knows each tier's limits and one file holds
each pattern. This hands the results over, so there is no second copy to keep in step.

Status: XCP is a draft proposal.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

#: Settings that ask for something only the Python gateway does.
NOT_HERE = {
    "XCP_VERIFY_URL": "sessions vouched for by a verifier",
    "XCP_SHARED_STATE": "shared Redis state (XCP_FAST_NODES is how several count as one)",
    "XCP_BRAKES_DB": "a brakes database (budgets are kept in the journal)",
    "XCP_APPROVERS": "approval by a person",
    "XCP_TOOL_PINS": "approved tools",
    "XCP_PURPOSES": "purposes and the three tiers",
    "XCP_OAUTH_AUDIENCE": "OAuth tokens",
    "XCP_OAUTH_JWKS": "OAuth tokens",
    "XCP_CLUSTER_CHARTER": "federation",
    "XCP_SEED_PEERS": "federation",
    "XCP_OPEN_DOOR": "certificates for anyone",
    "XCP_UPSTREAM_AUTH": "sign-in to servers that want an Authorization header",
}
SWITCHES = {"XCP_ENGINE": "the decision engine", "XCP_TOOL_FALLBACK": "federated tools",
            "XCP_TOOL_RELAY": "federated tools", "XCP_A2A_ACCEPT": "delegation from other nodes",
            "XCP_OTEL": "OpenTelemetry"}


class CannotStart(Exception):
    pass


def compiled_policy(pol: Any) -> dict[str, Any]:
    """A parsed policy with everything worked out that does not depend on a call."""
    from policy.language import _ANY, tier_rank
    anyone = lambda p: p.strip().lower() in _ANY                    # noqa: E731
    return {"Digest": pol.digest, "Rules": [{
        "ID": r.id, "Subject": r.subject, "Action": r.action, "Effect": str(r.effect),
        "Reversibility": r.reversibility.label,
        "AnySubject": anyone(r.subject), "AnyAction": anyone(r.action),
        "Specificity": 2 * (0 if r.action in ("*", "") else 1 if r.action.endswith("*") else 2)
        + (0 if r.subject in ("*", "") else 1),
        "Need": r.effective_min_tier(), "NeedA": tier_rank(r.effective_min_tier())[0],
        "NeedH": tier_rank(r.effective_min_tier())[1],
        "Human": r.effective_requires_human(), "Max": r.max_amount_minor,
        "Total": r.max_total_minor, "Currency": r.currency, "AmountField": r.amount_field,
        "Undo": r.undo, "Note": r.note, "Domains": list(r.domains)} for r in pol.rules]}


def configuration(env: Mapping[str, str]) -> dict[str, Any]:
    """The compiled gateway's configuration, or CannotStart with every reason."""
    from policy import parse_text
    from protocol.http_limits import seconds
    from protocol.mandate import signers_from
    from protocol.signing import MARK, is_hybrid
    from security.xcpsec import argfirewall, contentfirewall
    from trust.brakes import loop_from
    from trust.registrar import Registrar, from_env as registrar
    from trust.tiers import AgentTier, HumanTier, resolve
    from trustfirewall.limits import ALLOWANCES

    wrong: list[str] = []
    get = lambda k, d="": (env.get(k) or d).strip()                 # noqa: E731

    def number(k: str, d: str, least: int = 0, most: int = 1 << 50) -> int:
        try:
            n = int(get(k, d))
            if not least <= n <= most:
                raise ValueError
            return n
        except ValueError:
            wrong.append(f"{k} must be a whole number from {least} to {most}")
            return least

    for k, what in NOT_HERE.items():
        if get(k):
            wrong.append(f"{k} asks for {what}, which only the Python gateway has")
    for k, what in SWITCHES.items():
        if get(k, "0") == "1":
            wrong.append(f"{k}=1 asks for {what}, which only the Python gateway has")
    profile = get("XCP_PROFILE", "development").lower()
    if profile not in ("development", "production"):
        wrong.append("XCP_PROFILE must be development or production")
    production = profile == "production"
    if get("XCP_POSTURE", "enforce") != "enforce":
        wrong.append("XCP_POSTURE must be enforce")
    try:
        reg = registrar(dict(env))
        if reg.kind is not Registrar.MTLS:
            wrong.append("XCP_REGISTRAR must be mtls: here a certificate is who an agent is")
    except Exception as e:                              # noqa: BLE001
        reg = None
        wrong.append(f"XCP_REGISTRAR is unusable: {e}")
    for k in ("XCP_TLS_CERT", "XCP_TLS_KEY", "XCP_CLIENT_CA_BUNDLE", "XCP_JOURNAL"):
        if not get(k):
            wrong.append(f"{k} must be set")
    if get("XCP_JOURNAL") and Path(get("XCP_JOURNAL")).is_file():
        wrong.append("XCP_JOURNAL must be a directory here, not the Python gateway's file")
    try:
        signers = sorted(signers_from(get("XCP_MANDATE_SIGNERS")))
        if not signers:
            wrong.append("XCP_MANDATE_SIGNERS must list who may sign mandates")
    except ValueError as e:
        signers = []
        wrong.append(str(e))
    pq = get("XCP_PQ", "prefer") == "require"
    if get("XCP_PQ", "prefer") not in ("prefer", "require"):
        wrong.append("XCP_PQ must be prefer or require")
    if pq:
        wrong += [f"XCP_MANDATE_SIGNERS: {s} has no post-quantum key, and XCP_PQ=require"
                  for s in signers if not is_hybrid(s)]
        if get("XCP_NODE_KEY") and MARK not in get("XCP_NODE_KEY"):
            wrong.append("XCP_NODE_KEY is not a hybrid key, and XCP_PQ=require")
    security = get("XCP_SECURITY", "1") == "1"
    if production:
        if not security:
            wrong.append("XCP_SECURITY must be 1")
        if get("XCP_RATE_LIMIT", "1") == "0":
            wrong.append("XCP_RATE_LIMIT must not be 0")
        if not get("XCP_ADMIN_TOKEN"):
            wrong.append("XCP_ADMIN_TOKEN must be set")
    if get("XCP_LIMIT_FAIL_OPEN", "0") == "1":
        wrong.append("XCP_LIMIT_FAIL_OPEN must not be 1")
    try:
        ups = json.loads(get("XCP_UPSTREAMS", "{}"))
        if not (isinstance(ups, dict) and ups and all(
                isinstance(v, str) and v.startswith(("http://", "https://"))
                and k and "/" not in k for k, v in ups.items())):
            raise ValueError
    except ValueError:
        ups = {}
        wrong.append('XCP_UPSTREAMS must be like {"name": "https://server/mcp"}')

    rules = None
    if get("XCP_POLICY"):
        try:
            pol = parse_text(Path(get("XCP_POLICY")).read_text())
            bad = pol.validate()
            if bad:
                raise ValueError("; ".join(bad))
            rules = compiled_policy(pol)
            need = [r.id for r in pol.rules if str(r.effect) != "deny"
                    and r.effective_requires_human()]
            if need:
                wrong.append(f"XCP_POLICY rules {', '.join(need)} need a person's approval, "
                             "which only the Python gateway can ask for")
            want = get("XCP_POLICY_APPROVED_DIGEST")
            if want and want != pol.digest:
                wrong.append("XCP_POLICY is not the policy that was approved "
                             f"({pol.digest}, not {want})")
        except Exception as e:                          # noqa: BLE001
            wrong.append(f"XCP_POLICY could not be loaded: {e}")

    tiers = {}
    for name, a in ALLOWANCES.items():
        cell = resolve(AgentTier(int(name[1])), HumanTier(int(name[4])))
        tiers[name] = {"Rate": a.rate_per_min, "Burst": a.burst, "Concurrency": a.concurrency,
                       "Body": a.max_body_bytes, "MaySpend": cell.settlement != "none",
                       "SpendCap": cell.spend_cap_minor}
    try:
        loop = loop_from(get("XCP_LOOP_LIMIT"))
        times = [seconds(get("XCP_HEADER_TIMEOUT", "10")), seconds(get("XCP_BODY_TIMEOUT", "30"))]
    except Exception as e:                              # noqa: BLE001
        loop, times = (20, 60), [10, 30]
        wrong.append(str(e))
    if get("XCP_TOOL_RESULTS", "mark") not in ("mark", "withhold"):
        wrong.append("XCP_TOOL_RESULTS must be mark or withhold")
    try:
        nodes = json.loads(get("XCP_FAST_NODES", "{}"))
        nodes = {str(n): {"URL": str(v["url"]), "Footprint": str(v["footprint"]).lower()}
                 for n, v in nodes.items()}
        if len(nodes) == 1 or bool(nodes) != bool(get("XCP_FAST_NODE")):
            raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError):
        nodes = {}
        wrong.append('XCP_FAST_NODES must be like {"a": {"url": "https://a:8080", "footprint": '
                     '"0x…"}, "b": …}, with this gateway\'s own name in XCP_FAST_NODE')
    conf = {
        "Listen": f"{get('HOST', '0.0.0.0')}:{number('PORT', '8080', 1, 65535)}",
        "QUIC": f"{get('HOST', '0.0.0.0')}:{number('XCP_QUIC_PORT', '', 1, 65535)}"
        if get("XCP_QUIC_PORT") else "",
        "Cert": get("XCP_TLS_CERT"), "Key": get("XCP_TLS_KEY"),
        "ClientCA": get("XCP_CLIENT_CA_BUNDLE"),
        "Gateway": "/".join(filter(None, (get("XCP_GATEWAY_ID", "gw-local"), get("XCP_FAST_NODE")))),
        "Journal": get("XCP_JOURNAL"),
        "JournalBytes": number("XCP_FAST_JOURNAL_FILE_MB", "256", 1, 1 << 20) << 20,
        "AnswerBytes": number("XCP_FAST_ANSWER_MB", "256", 1, 1 << 20) << 20,
        "MaxKeys": number("XCP_FAST_MAX_KEYS", "5000000", 1000),
        "Threads": number("XCP_FAST_THREADS", "0", 0, 1024),
        "Upstreams": ups, "Signers": signers, "ChainID": number("CHAIN_ID", "8453", 1),
        "Production": production, "RateLimit": get("XCP_RATE_LIMIT", "1") != "0",
        "Security": security, "MaxAgent": int(reg.ceiling) if reg else 0,
        "MaxHuman": 0 if production else 2, "Tiers": tiers,
        # The Python gateway's 120000 units a minute is 400 calls a second.
        "GlobalRate": number("XCP_GLOBAL_RATE", "0"),
        "GlobalInflight": number("XCP_GLOBAL_CONCURRENCY", "8192"),
        "LoopMost": loop[0], "LoopWindow": loop[1], "Policy": rules,
        "ToolResults": get("XCP_TOOL_RESULTS", "mark"),
        "Origins": [o.strip() for o in get("XCP_MCP_ORIGINS").split(",") if o.strip()],
        "RequireKey": get("XCP_REQUIRE_RETRY_KEY", "0") == "1",
        "SealedOnly": get("XCP_SEALED_CREDENTIALS_ONLY", "0") == "1",
        "MaxCredential": number("XCP_MAX_UPSTREAM_CREDENTIAL", "8192"),
        "HeaderTimeout": times[0], "BodyTimeout": times[1],
        "MaxConnections": number("XCP_MAX_CONNECTIONS", "20000", 1),
        "MaxPerAddress": number("XCP_MAX_CONNECTIONS_PER_ADDRESS", "2048"),
        "Node": get("XCP_FAST_NODE"), "Nodes": nodes,
        "RingReset": get("XCP_FAST_RING_RESET", "0") == "1", "PQ": pq,
        "ShellMeta": argfirewall._SHELL_META.pattern,
        "InjectHints": argfirewall._INJECT_HINTS.pattern,
        "Signatures": [[n, rx.pattern] for n, rx in contentfirewall._SIGNATURES]}
    if wrong:
        raise CannotStart("\n  - ".join(["the compiled gateway cannot run this:", *wrong]))
    return conf


def binary() -> str:
    for p in (os.getenv("XCP_FAST_BINARY", ""), str(Path(__file__).with_name("xcp-fast"))):
        if p and os.access(p, os.X_OK):
            return p
    found = shutil.which("xcp-fast")
    if not found:
        raise CannotStart("the compiled gateway is not built. Run `make fast` (it needs Go), or "
                          "use the container image")
    return found


def main() -> int:
    try:
        conf, exe = configuration(os.environ), binary()
    except CannotStart as e:
        print(f"[fast] refusing to start: {e}", file=sys.stderr, flush=True)
        return 1
    fd = os.memfd_create("xcp-fast", 0) if hasattr(os, "memfd_create") else -1
    if fd < 0:
        print("[fast] refusing to start: needs Linux", file=sys.stderr)
        return 1
    os.write(fd, json.dumps(conf).encode())
    os.lseek(fd, 0, os.SEEK_SET)
    os.set_inheritable(fd, True)
    os.execv(exe, [exe, "run", f"/proc/self/fd/{fd}"])


if __name__ == "__main__":
    raise SystemExit(main())
