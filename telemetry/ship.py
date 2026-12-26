"""
telemetry.ship — copy the journal to the security team's own tool, as it is written.

Runs beside the gateway, not inside it: a slow or absent collector must not slow a
call, and one that is down must not lose a record. It reads the journal file, sends
what is new, and remembers how far it got only after the other side said yes. So
every record arrives at least once; (gateway, seq) tells a repeat from a new one.

Each record carries its place in the chain, which makes any record held elsewhere a
checkpoint: `python -m telemetry.journal verify journal.jsonl --checkpoint rec.json`.
That is what shows a journal that was cut short or rewritten afterwards.

It also sends three kinds of its own:

    journal-altered    a line does not follow from the one before
    journal-replaced   the file no longer contains what was already sent
    shipper-alive      every five minutes, so that silence means something

Status: XCP is a draft proposal.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

from protocol.hashing import digest
from receipts.receipt import GENESIS
from telemetry.journal import _parse

BATCH, MAX_READ = 200, 1024 * 1024
ALIVE, MAX_WAIT = 300, 60


class ShipError(Exception):
    pass


def _event(fmt: str, rec: dict[str, Any]) -> dict[str, Any]:
    if fmt == "splunk":
        return {"time": rec.get("at", 0) / 1000, "source": "xcp",
                "sourcetype": "xcp:journal", "event": rec}
    return rec


class Shipper:
    def __init__(self, journal: str, state: str, post: Callable[[bytes], int],
                 fmt: str = "json", clock: Callable[[], float] = time.time) -> None:
        if fmt not in ("json", "splunk"):
            raise ShipError(f"XCP_SIEM_FORMAT must be json or splunk, not {fmt!r}")
        self.journal, self.state, self.post = journal, state, post
        self.fmt, self.clock = fmt, clock
        self.at = {"start": 0, "end": 0, "seq": -1, "head": GENESIS, "gateway": "",
                   "torn": ""}
        self.last_sent = 0.0
        try:
            with open(state, encoding="utf-8") as f:
                self.at.update(json.load(f))
        except FileNotFoundError:
            pass
        except ValueError as e:
            raise ShipError(f"{state} is damaged ({e}); delete it to send the whole "
                            "journal again")

    def _own(self, kind: str, reason: str = "") -> dict[str, Any]:
        return {"kind": kind, "at": int(self.clock() * 1000), "reason": reason,
                "gateway": self.at["gateway"], "after": self.at["seq"]}

    def _still_there(self, f) -> bool:
        """Is the last line sent still where it was?"""
        if not self.at["end"]:
            return True
        f.seek(self.at["start"])
        line = f.read(self.at["end"] - self.at["start"])
        if self.at["torn"]:
            return digest(line.rstrip(b"\n")) == self.at["torn"]
        return ((_parse(line) or {}).get("hash") == self.at["head"])

    def step(self) -> int:
        """Send one batch. Returns how many events went; raises if it was refused."""
        events: list[dict[str, Any]] = []
        at = dict(self.at)
        try:
            f = open(self.journal, "rb")
        except FileNotFoundError:
            f = None                                # the gateway has not started yet
        if f:
            with f:
                if not self._still_there(f):
                    events.append(self._own("journal-replaced", "the file no longer "
                                            "contains what was already sent"))
                    at.update(start=0, end=0, seq=-1, head=GENESIS, torn="")
                f.seek(at["end"])
                size = 0
                while len(events) < BATCH and size < MAX_READ:
                    line = f.readline()
                    if not line.endswith(b"\n"):
                        break                       # still being written
                    size += len(line)
                    at["start"], at["end"] = at["end"], at["end"] + len(line)
                    rec = _parse(line)
                    # A crash leaves half a line, and the next record owns up to it.
                    if at["torn"] and not (rec and rec.get("kind") == "recovered"
                                           and rec.get("torn") == at["torn"]):
                        events.append(self._own("journal-altered",
                                                f"unreadable line after {at['seq']}"))
                    if rec is None:
                        at["torn"] = digest(line.rstrip(b"\n"))
                        continue
                    if rec["prev"] != at["head"] or rec["seq"] != at["seq"] + 1:
                        events.append(self._own("journal-altered", f"{rec['seq']} does "
                                                f"not follow {at['seq']}"))
                    at.update(seq=rec["seq"], head=rec["hash"], torn="",
                              gateway=rec.get("gateway", ""))
                    events.append(rec)
        if not events and self.clock() - self.last_sent >= ALIVE:
            events.append(self._own("shipper-alive"))
        if not events:
            return 0
        out = [_event(self.fmt, e) for e in events]
        body = ("\n".join(map(json.dumps, out)) if self.fmt == "splunk"
                else json.dumps(out)).encode()
        code = self.post(body)
        if not 200 <= code < 300:
            raise ShipError(f"the collector answered {code}")
        self.last_sent = self.clock()
        if at != self.at:
            tmp = self.state + ".tmp"
            with open(os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w",
                      encoding="utf-8") as s:
                json.dump(at, s)
                s.flush()
                os.fsync(s.fileno())
            os.replace(tmp, self.state)
            self.at = at
        return len(events)

    def run(self, sleep: Callable[[float], None] = time.sleep) -> None:
        wait = 1.0
        while True:
            try:
                n = self.step()
                wait = 1.0
                if not n:
                    sleep(1)
            except Exception as e:                      # noqa: BLE001
                # Never skip: a gap nobody chose is worse than a late record.
                print(f"[shipper] WARNING: nothing sent, will retry in {wait:.0f}s "
                      f"({type(e).__name__}: {e})", flush=True)
                sleep(wait)
                wait = min(wait * 2, MAX_WAIT)


def from_env() -> Shipper:
    url, journal = os.getenv("XCP_SIEM_URL", ""), os.getenv("XCP_JOURNAL", "")
    if not url or not journal:
        raise ShipError("set XCP_SIEM_URL and XCP_JOURNAL")
    u = urlsplit(url)
    if u.scheme != "https" and not (u.scheme == "http" and u.hostname in
                                    ("localhost", "127.0.0.1", "::1")):
        raise ShipError("XCP_SIEM_URL must be https, or http to this machine")
    fmt, token = os.getenv("XCP_SIEM_FORMAT", "json"), os.getenv("XCP_SIEM_TOKEN", "")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"{'Splunk' if fmt == 'splunk' else 'Bearer'} {token}"
    import httpx
    import ssl
    ca = os.getenv("XCP_SIEM_CA", "")
    client = httpx.Client(timeout=30, headers=headers, verify=(
        ssl.create_default_context(cafile=ca) if ca else True))
    return Shipper(journal, os.getenv("XCP_SIEM_STATE", "") or journal + ".shipped",
                   lambda body: client.post(url, content=body).status_code, fmt)


if __name__ == "__main__":
    try:
        shipper = from_env()
    except (ShipError, OSError) as e:
        raise SystemExit(f"[shipper] refusing to start: {e}")
    print(f"[shipper] sending {shipper.journal} from record {shipper.at['seq'] + 1}",
          flush=True)
    shipper.run()
