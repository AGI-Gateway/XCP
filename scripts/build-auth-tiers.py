#!/usr/bin/env python3
"""
Rebuild connectors/snapshot/auth.json: how each catalog entry authenticates.

    git clone --depth 1 https://github.com/APIs-guru/openapi-directory
    python scripts/build-auth-tiers.py --specs openapi-directory
    python scripts/build-auth-tiers.py --probe        # ask the live endpoints

--specs reads the published OpenAPI document of every `wrappable` API.
--probe asks each `routable` server for its OAuth metadata (RFC 9728). It sends
no credential and calls no tool. The two can be run separately; each keeps what
the other found.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import urllib.request
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from functools import partial
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from connectors.authtier import DATA, Placement, from_metadata, from_schemes


def read_spec(specs: str, entry: dict) -> tuple[str, Placement]:
    import yaml
    rel = unquote(entry["specUrl"].split("/main/", 1)[-1])
    path = (Path(specs) / rel).resolve()
    if not path.is_relative_to(Path(specs).resolve()) or not path.is_file():
        return entry["id"], Placement(None, "none", "the spec is no longer published")
    try:
        loader = getattr(yaml, "CBaseLoader", yaml.BaseLoader)
        doc = yaml.load(path.read_text(encoding="utf-8"), Loader=loader)
        schemes = ((doc.get("components") or {}).get("securitySchemes")
                   or doc.get("securityDefinitions") or {})
    except Exception:
        return entry["id"], Placement(None, "none", "the spec could not be read")
    return entry["id"], from_schemes(schemes)


def metadata_url(endpoint: str) -> str:
    u = urlsplit(endpoint)
    return (f"https://{u.netloc}/.well-known/oauth-protected-resource"
            f"{u.path.rstrip('/')}")


def probe(entry: dict) -> tuple[str, Placement | None]:
    """None when the server could not be asked, which is not an answer."""
    try:
        req = urllib.request.Request(metadata_url(entry["endpoint"]),
                                     headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return entry["id"], from_metadata(json.loads(r.read(65536)))
    except urllib.error.HTTPError as e:
        return entry["id"], from_metadata(None) if e.code == 404 else None
    except Exception:
        return entry["id"], None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--specs", help="a clone of APIs-guru/openapi-directory")
    ap.add_argument("--probe", action="store_true")
    a = ap.parse_args()
    if not a.specs and not a.probe:
        ap.error("give --specs, --probe or both")
    servers = json.loads((ROOT / "connectors/snapshot/servers.json")
                         .read_text(encoding="utf-8"))["servers"]
    data = (json.loads(DATA.read_text(encoding="utf-8")) if DATA.exists()
            else {"placements": {}})
    found = {}
    if a.specs:
        todo = [e for e in servers if e["kind"] == "wrappable"]
        with ProcessPoolExecutor() as pool:
            found.update(pool.map(partial(read_spec, a.specs), todo, chunksize=8))
        data["specs"] = {
            "source": "https://github.com/APIs-guru/openapi-directory",
            "commit": subprocess.run(["git", "-C", a.specs, "rev-parse", "HEAD"],
                                     capture_output=True, text=True).stdout.strip(),
            "read": time.strftime("%Y-%m-%d")}
    if a.probe:
        todo = [e for e in servers if e["kind"] == "routable"]
        with ThreadPoolExecutor(8) as pool:
            answers = dict(pool.map(probe, todo))
        got = {k: v for k, v in answers.items() if v is not None}
        print(f"{len(got)} of {len(todo)} live servers answered")
        found.update(got)
        if got:
            data["probed"] = time.strftime("%Y-%m-%d")
    data["placements"].update({k: [p.tier, p.evidence, p.why]
                               for k, p in found.items()})
    data["placements"] = dict(sorted(data["placements"].items()))
    DATA.write_text(json.dumps(data, indent=0, ensure_ascii=False) + "\n",
                    encoding="utf-8")
    print(Counter(p.tier or "undetermined" for p in found.values() if p))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
