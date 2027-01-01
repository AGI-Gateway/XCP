"""
directory.book — which gateways are listed, and what was last seen of each.

A listing says one thing: at the time shown, this domain served a node record that is
signed by the identity it names and bound to the certificate the domain presents. It is
not an endorsement, and no gateway takes it as a reason to trust another.

WHAT A STRANGER CAN DO
----------------------
Anyone can name a domain. What is listed then comes from that domain and not from the
request, so nobody can list a gateway they do not run under a description of their own.
A domain that fails its checks is never added. One identity has one listing, so a single
gateway cannot fill the list under many names. An identity that changes under a listed
domain is shown as a fault and not taken over.

A NAME UNDER THIS DOMAIN
------------------------
With a base domain set, a gateway that joins also gets a name here which forwards to it:
gw.acme.example becomes gw-acme-example.<base>. The name is made from the gateway's own
domain and never chosen, so nobody can ask for one that looks like somebody else's. It
works only while the gateway passes its checks, and goes when the listing does.

Status: XCP is a draft proposal.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, Awaitable, Callable, Optional

MAX_NODES = 1000
FORGET = 7 * 86400          # a joined gateway that fails for this long is dropped
AT_ONCE = 16

PENDING, LIVE, FAILING = "pending", "live", "failing"


class Refused(Exception):
    """Why a gateway is not listed, in words its operator can act on."""

    def __init__(self, why: str, status: int = 422) -> None:
        super().__init__(why)
        self.status = status


@dataclass
class Seen:
    """What one check of one gateway found. Everything here is the gateway's own word
    except that the identity, the domain and the certificate belong together."""
    node_id: str
    gateway_url: str
    sequence: int = 0
    operator: str = ""
    site: str = ""
    accepts_peering: bool = True
    posture: str = ""
    registrar: str = ""
    purposes: bool = False
    heaven: bool = False
    upstreams: list = field(default_factory=list)


@dataclass
class Entry:
    domain: str
    founding: bool = False
    added: int = 0
    state: str = PENDING
    checked: int = 0
    last_live: int = 0
    problem: str = ""
    seen: Optional[Seen] = None
    name: str = ""              # its label under this directory's own domain

    def public(self, base: str = "") -> dict[str, Any]:
        d = asdict(self)
        name = d.pop("name")
        if base and name:
            d["address"] = f"https://{name}.{base}"
        d["status"] = d.pop("state")
        d["listedNotEndorsed"] = True
        return d


Check = Callable[[str, int], Awaitable[Seen]]


class Book:
    """The list, in one JSON file. One process owns it."""

    def __init__(self, check: Check, founding: list[str], path: str = "",
                 clock: Callable[[], float] = time.time, base: str = "") -> None:
        self._check, self._path, self._clock, self.base = check, path, clock, base
        self.entries: dict[str, Entry] = {}
        self._gate = asyncio.Semaphore(AT_ONCE)
        if path and Path(path).exists():
            # An unreadable file stops the start: carrying on would drop every gateway
            # that had joined and then save that.
            for d in json.loads(Path(path).read_text(encoding="utf-8")):
                seen = d.pop("seen", None)
                self.entries[d["domain"]] = Entry(
                    **_known(Entry, d), seen=Seen(**_known(Seen, seen)) if seen else None)
        for e in self.entries.values():
            e.founding = e.domain in founding
        for name in founding:
            self.entries.setdefault(name, Entry(name, founding=True, added=self._now()))
        for e in self.entries.values():
            self._name(e)

    def _now(self) -> int:
        return int(self._clock())

    def save(self) -> None:
        if not self._path:
            return
        _write(self._path, json.dumps([asdict(e) for e in self.entries.values()]))
        if self.base:
            # For whatever gets their certificates (deploy/aws/node.sh). People type www.
            _write(self._path + ".names", "www\n" + "".join(
                f"{e.name}\n" for e in self.entries.values() if e.name))

    def _name(self, e: Entry) -> None:
        """Give it its name here, unless it has one or its own domain is already under ours."""
        if e.name or not self.base or e.domain == self.base or e.domain.endswith("." + self.base):
            return
        # The domain has a dot, so the name has a hyphen: never "www", "api" or "login".
        name = e.domain.replace(".", "-")
        taken = {x.name for x in self.entries.values()}
        # "xn--" is for other alphabets, and would not read as the domain it came from.
        if len(name) > 63 or name in taken or name[2:4] == "--":
            name = f"{name[:48].strip('-')}-{hashlib.sha256(e.domain.encode()).hexdigest()[:10]}"
            name = ("gw-" + name.replace("--", "-")) if name[2:4] == "--" else name
        e.name = name

    def named(self, name: str) -> Optional[Entry]:
        return next((e for e in self.entries.values() if name and e.name == name), None)

    def _holder(self, node_id: str) -> Optional[Entry]:
        return next((e for e in self.entries.values()
                     if e.seen and e.seen.node_id.lower() == node_id.lower()), None)

    def _unclaimed(self, domain: str, seen: Seen) -> None:
        other = self._holder(seen.node_id)
        if other is not None and other.domain != domain:
            raise Refused(f"this node identity is already listed as {other.domain}", 409)

    async def join(self, domain: str) -> tuple[Entry, bool]:
        """List a gateway if it passes now. (entry, whether it is new)."""
        if domain in self.entries:
            return self.entries[domain], False
        if len(self.entries) >= MAX_NODES:
            raise Refused("the directory is full", 503)
        async with self._gate:
            seen = await self._check(domain, 0)
        # Again, because others were served while this one was checked.
        if domain in self.entries:
            return self.entries[domain], False
        if len(self.entries) >= MAX_NODES:
            raise Refused("the directory is full", 503)
        self._unclaimed(domain, seen)
        now = self._now()
        e = self.entries[domain] = Entry(domain, added=now, state=LIVE, checked=now,
                                         last_live=now, seen=seen)
        self._name(e)
        self.save()
        return e, True

    async def _refresh(self, e: Entry) -> None:
        try:
            async with self._gate:
                seen = await self._check(e.domain, e.seen.sequence if e.seen else 0)
            if e.seen and seen.node_id.lower() != e.seen.node_id.lower():
                raise Refused("its node identity has changed since it was listed")
            self._unclaimed(e.domain, seen)
        except Refused as r:
            e.state, e.problem = FAILING, str(r)
        except Exception as x:                          # noqa: BLE001
            e.state, e.problem = FAILING, f"the check failed ({type(x).__name__})"
        else:
            e.seen, e.state, e.problem = seen, LIVE, ""
            e.last_live = self._now()
        e.checked = self._now()

    async def refresh(self) -> None:
        await asyncio.gather(*(self._refresh(e) for e in list(self.entries.values())))
        now = self._now()
        for e in list(self.entries.values()):
            if not e.founding and e.state == FAILING and now - max(e.last_live, e.added) > FORGET:
                del self.entries[e.domain]
        self.save()

    def listed(self) -> list[Entry]:
        return sorted(self.entries.values(), key=lambda e: (not e.founding, e.domain))


def _write(path: str, text: str) -> None:
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(path + ".tmp", path)


def _known(cls: type, d: dict) -> dict:
    """Fields this version has, so that a file from another version still opens."""
    return {f.name: d[f.name] for f in fields(cls) if f.name in d}
