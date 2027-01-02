"""
directory.monitor — what synthetic checks of the integrations found.

Agents run by the operator of this directory make a read-only call to each vendor through
a gateway, and report here how it went and how long it took (deploy/agentcore). This keeps
a week of that and sums it up.

WHAT THE FIGURES ARE NOT
------------------------
They are not traffic of real callers, and not a vendor's own status. They say that one
test account got one answer through one gateway. Without a key an agent still asks, and a
vendor that asks it to sign in was reached: that is shown as just that, and not as health.
Silence is "not tested".

WHO MAY REPORT
--------------
Whoever holds the key whose public half is in XCP_DIRECTORY_CHECKERS. A report is signed
the way an agent proves a domain to a gateway (trust.vouch), and the same file is served at
the address where gateways look for it. So the agents enter Hearth under this directory's
name, and no second secret exists. A report holds only what is listed in `_read`: there is
no field that an account, a key or a customer's data could be in.

Status: XCP is a draft proposal.
"""
from __future__ import annotations

import json
import math
import time
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Optional

from trust.vouch import DIRECTORY, VouchError, Voucher

from .book import _write

PATH = "/v1/checks"
DAY, KEEP = 86400, 7 * 86400
LATE = 600                          # seconds a report may take to get here
OK, REACHED, BAD, SKIP = "ok", "reached", "failing", "untested"
#: Why, and the result each goes with. Nothing else is taken, so nothing else is shown.
WHY = {"": OK, "reached": REACHED, "gateway": BAD, "vendor": BAD, "timeout": BAD, "rate_limited": SKIP}
GATEWAYS = "gateways"               # the agent that looks at the gateways themselves

HEALTHY, REACHABLE, DEGRADED, FAILING, UNTESTED, STALE, OWN = (
    "healthy", "reachable, sign-in not tested", "degraded", "failing", "not tested", "no recent check", "your own address")

MEANING = ("Synthetic monitoring: agents of this directory's operator make one read-only call, through "
           "one gateway after another. Healthy means that a test account signed in and got its answer. "
           "Reachable means that the vendor answered by asking for a key, and that nothing behind the "
           "sign-in was tested. The time is from the agent through the gateway to the vendor and back. "
           "Largest is by the number of tools the test account was offered. "
           "This is not the vendor's own status, and no vendor endorses it.")

#: How an integration stands, in the order shown: fine, answering, not available, and the rest.
GOOD, WAIT, GONE, NONE = "good", "wait", "gone", "none"
GROUP = {HEALTHY: GOOD, REACHABLE: WAIT, DEGRADED: WAIT, FAILING: GONE}
#: What each state is called where people read it. /v1/checks keeps the names it has had.
SHOWN = {HEALTHY: "Healthy", REACHABLE: "Reachable, not signed in", DEGRADED: "Partly available",
         FAILING: "Not available"}


def catalog() -> list[dict[str, str]]:
    from connectors.loader import load_catalog
    return sorted(({"id": e.id, "name": e.name,
                    "address": "own" if e.verification_status == "self_hosted" else "shared"}
                   for e in load_catalog()), key=lambda d: d["name"].lower())


class Checks:
    """The reports of a week, in one JSON file. One process owns it."""

    def __init__(self, keys: str, url: str, path: str = "", *,
                 known: Optional[list[dict[str, str]]] = None,
                 clock: Callable[[], float] = time.time) -> None:
        if not url.startswith("https://"):
            raise RuntimeError("XCP_DIRECTORY_CHECKERS needs XCP_DIRECTORY_URL, an https:// address: "
                               "a report is signed for it")
        self.keys = Path(keys).read_bytes()
        found = json.loads(self.keys)
        if not isinstance(found, dict) or not found.get("keys") or any(
                "d" in k for k in found["keys"]):
            raise RuntimeError(f"{keys} must hold public keys, as `xcp identity` prints them")
        self.url, self._path, self._clock = url, path, clock
        self.known = catalog() if known is None else known
        self._names = {c["id"] for c in self.known if c["address"] == "shared"} | {GATEWAYS}

        async def ours(address: str) -> bytes:
            if address != url + DIRECTORY:
                raise VouchError("only this directory's own agents report here")
            return self.keys
        self._voucher = Voucher(url, get=ours, clock=clock)
        #: {integration: {gateway: [[at, result, why, ms, every, tools?], ...]}}, oldest first
        self.seen: dict[str, dict[str, list[list[Any]]]] = {}
        if path and Path(path).exists():
            self.seen = json.loads(Path(path).read_text(encoding="utf-8"))

    # ── taking a report ──

    async def report(self, headers: Mapping[str, str], body: bytes,
                     gateways: Iterable[str]) -> tuple[int, dict[str, Any]]:
        try:
            await self._voucher.domain("POST", PATH, headers, body)
        except (VouchError, ValueError) as e:
            return 401, {"error": str(e)}
        try:
            name, gateway, row = self._read(json.loads(body), set(gateways))
        except (ValueError, TypeError, KeyError, RecursionError) as e:
            return 400, {"error": f"not a report: {e}"}
        rows = self.seen.setdefault(name, {}).setdefault(gateway, [])
        if rows and row[0] <= rows[-1][0]:
            return 409, {"error": "a report for this time is already here"}
        rows.append(row)
        self._forget()
        if self._path:
            _write(self._path, json.dumps(self.seen, separators=(",", ":")))
        return 200, {"kept": True}

    def _read(self, d: Any, gateways: set[str]) -> tuple[str, str, list[Any]]:
        if not isinstance(d, dict) or set(d) - {"tools"} != {"integration", "gateway", "at", "why", "ms", "every"}:
            raise ValueError("it must have integration, gateway, at, why, ms and every, and may have tools")
        name, gateway, at, why, ms, every = (d[k] for k in (
            "integration", "gateway", "at", "why", "ms", "every"))
        if name not in self._names:
            raise ValueError("no such integration")
        if gateway not in gateways:
            raise ValueError("that gateway is not listed here")
        if why not in WHY:
            raise ValueError("why is not one of the known reasons")
        if type(at) is not int or abs(self._clock() - at) > LATE:
            raise ValueError("at must be the time of the check, and recent")
        if type(every) is not int or not 60 <= every <= DAY:
            raise ValueError("every must be 60 to 86400 seconds")
        if (type(ms) is not int or not 0 <= ms <= 300_000) if WHY[why] in (OK, REACHED) else ms is not None:
            raise ValueError("ms goes with a check that got an answer, and only with that")
        row = [at, WHY[why], why, ms, every]
        if "tools" in d:
            if WHY[why] != OK or type(d["tools"]) is not int or not 0 < d["tools"] <= 100_000:
                raise ValueError("tools is how many were offered, and goes with a call that succeeded")
            row.append(d["tools"])
        return name, gateway, row

    def _forget(self) -> None:
        since = self._clock() - KEEP
        for name, by in list(self.seen.items()):
            for gateway, rows in list(by.items()):
                by[gateway] = [r for r in rows if r[0] > since]
                if not by[gateway]:
                    del by[gateway]
            if not by:
                del self.seen[name]

    # ── summing up ──

    def _sum(self, name: str) -> dict[str, Any]:
        now = self._clock()
        by = {g: [r for r in rows if r[0] > now - KEEP] for g, rows in self.seen.get(name, {}).items()}
        last = {g: rows[-1] for g, rows in by.items() if rows}
        if not last:
            return {"state": UNTESTED}
        newest = max(last.values(), key=lambda r: r[0])
        # Each gateway has its turn, so a turn of all of them may pass between two of one.
        fresh = [r for r in last.values() if now - r[0] <= 3 * r[4] * max(1, len(last)) + LATE]
        tried = [r for r in fresh if r[1] != SKIP]
        if not fresh:
            state = STALE
        elif newest[1] == SKIP or not tried:
            state = UNTESTED
        else:
            good = sum(r[1] != BAD for r in tried)
            state = (FAILING if not good else DEGRADED if good < len(tried) else
                     HEALTHY if all(r[1] == OK for r in tried) else REACHABLE)
        out: dict[str, Any] = {"state": state, "checked": newest[0], "checkedEvery": newest[4]}
        if state == UNTESTED:
            return out
        counted = [r for r in fresh if len(r) > 5]
        if state == HEALTHY and counted:
            out["tools"] = max(counted, key=lambda r: r[0])[5]
        for label, span in (("day", DAY), ("week", KEEP)):
            rows = [r for rows in by.values() for r in rows if r[0] > now - span and r[1] != SKIP]
            answered = [r for r in rows if r[1] != BAD]
            # Being asked for a key is quicker than an answer. The two are not one figure.
            kind = REACHED if state == REACHABLE or not any(r[1] == OK for r in answered) else OK
            times = sorted(r[3] for r in answered if r[1] == kind)
            out[label] = {"checks": len(rows), "answered": len(answered)}
            if rows:
                # Down, not to the nearest: 999 of 1,000 is not 100%.
                out[label]["availability"] = math.floor(1000 * len(answered) / len(rows)) / 10
            if times:
                out[label]["medianMs"] = times[(len(times) - 1) // 2]
                out[label]["p95Ms"] = times[math.ceil(0.95 * len(times)) - 1]
        return out

    def listed(self, offered: Mapping[str, int]) -> list[dict[str, Any]]:
        """
        Every integration of the catalog, the healthy ones first and the largest of those at the
        top. `offered`: on how many live gateways each is.
        """
        order = (GOOD, WAIT, GONE, NONE)
        return sorted(({**c, "gateways": offered.get(c["id"], 0),
                        **({"state": OWN} if c["address"] == "own" else self._sum(c["id"]))}
                       for c in self.known),
                      key=lambda d: (order.index(GROUP.get(d["state"], NONE)), -d.get("tools", 0),
                                     d["state"] == DEGRADED, d["state"] == OWN, d["name"].lower()))

    def document(self, offered: Mapping[str, int]) -> dict[str, Any]:
        return {"kind": "synthetic monitoring", "note": MEANING, "generatedAt": int(self._clock()),
                "gateways": self._sum(GATEWAYS), "integrations": self.listed(offered)}


def offered_by(upstreams: Iterable[Iterable[str]]) -> dict[str, int]:
    out: dict[str, int] = {}
    for names in upstreams:
        for n in set(names):
            out[n] = out.get(n, 0) + 1
    return out


def shown(state: str) -> str:
    return SHOWN.get(state) or state[:1].upper() + state[1:]


def counts(rows: Iterable[Mapping[str, Any]]) -> str:
    """Such as "6 healthy · 10 reachable, not signed in · 0 not available". Nothing bad is left out."""
    states = [r["state"] for r in rows]
    return " · ".join(f"{states.count(s)} {SHOWN[s].lower()}" for s in SHOWN
                      if s != DEGRADED or s in states)


def figures(row: Mapping[str, Any]) -> tuple[str, str, str]:
    """(24 hours, 7 days, typical time) in words, or a dash where nothing is known. /v1/checks has the rest."""
    day, week = row.get("day") or {}, row.get("week") or {}

    def share(d: Mapping[str, Any]) -> str:
        return f"{d['availability']:g}%" if "availability" in d else "–"
    return share(day), share(week), f"{day['medianMs']:,} ms" if "medianMs" in day else "–"
