"""
telemetry.journal — what every agent did and why it was allowed, in a chain.

A log answers "which endpoint was hit". This answers "which agent, on whose
signed purpose, tried what, who or what decided, and what came of it", one line of
JSON at a time. Every line commits to the one before it, using the same chain as
the receipts, so editing, removing or reordering a line breaks every line after.

THE ORDER MATTERS
-----------------
A permitted call is written down BEFORE it leaves. If it cannot be written it does
not go, because an action nobody can account for afterwards is the thing this file
exists to prevent. Its result follows as a second line.

WHAT A CHAIN CANNOT SHOW BY ITSELF
----------------------------------
Whoever can write the file can rewrite all of it, or cut off the end. A signed
checkpoint kept somewhere else is what catches that, so collect
GET /admin/journal/checkpoint on a schedule, from another machine.

WHAT IS STORED
--------------
Names and digests, never arguments or results. A digest of something guessable can
be guessed, so treat the file as personal data. Callers who could not prove who
they are appear in the ordinary log and not here, so a stranger cannot fill the
disk.

    python -m telemetry.journal verify journal.jsonl [--checkpoint c.json --signer 0x…]
    python -m telemetry.journal show journal.jsonl --trace 4bf92f…

Status: XCP is a draft proposal.
"""

from __future__ import annotations

import fcntl
import json
import os
import threading
import time
from typing import Any, Callable, Iterator, Optional

from protocol.hashing import digest
from receipts.receipt import GENESIS, CallChain

MAX_TEXT = 500


class JournalError(Exception):
    pass


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8", "replace")


def _short(v: Any) -> Any:
    """An agent chooses its tool names. It does not choose how much disk they use."""
    if isinstance(v, str) and len(v) > MAX_TEXT:
        return v[:MAX_TEXT] + "…" + digest(v.encode("utf-8", "replace"))[:18]
    return v


def _link(rec: dict[str, Any]) -> str:
    body = {k: v for k, v in rec.items() if k != "hash"}
    return CallChain._link(rec["prev"], digest(canonical(body)))


def _parse(line: bytes) -> Optional[dict[str, Any]]:
    try:
        rec = json.loads(line)
        return rec if (isinstance(rec, dict) and _link(rec) == rec["hash"]
                       and type(rec["seq"]) is int) else None
    except (ValueError, KeyError, TypeError):
        return None


class Journal:
    def __init__(self, path: str, *, gateway: str = "", key: str = "",
                 clock: Callable[[], float] = time.time) -> None:
        self._gateway, self._key, self._clock = gateway, key, clock
        self._lock = threading.Lock()
        self._f = os.fdopen(os.open(path, os.O_CREAT | os.O_RDWR | os.O_APPEND, 0o600),
                            "r+b", buffering=0)
        self._end, self.seq, self.head = 0, -1, GENESIS
        with self._lock:
            fcntl.flock(self._f, fcntl.LOCK_EX)
            try:
                self._catch_up(starting=True)
            finally:
                fcntl.flock(self._f, fcntl.LOCK_UN)

    def _catch_up(self, starting: bool = False) -> None:
        """Find the last line, which another worker may have written."""
        size = os.fstat(self._f.fileno()).st_size
        if size == self._end:
            return
        if size < self._end:
            raise JournalError("the journal got shorter while in use")
        back = 65536
        while True:
            at = max(0, size - back)
            self._f.seek(at)
            lines = self._f.read(size - at).split(b"\n")
            tail = lines.pop()                     # b"" when the last write finished
            whole = [ln for ln in (lines if at == 0 else lines[1:]) if ln]
            if whole or at == 0:
                break
            back *= 4
        last = _parse(whole[-1]) if whole else None
        if whole and last is None:
            raise JournalError("the last line of the journal has been altered; move "
                               "the file aside and find out why")
        if last:
            self.seq, self.head = last["seq"], last["hash"]
        self._end = size
        if tail:
            # A crash mid-write. Close the line off and say so, in the chain.
            self._f.write(b"\n")
            self._end += 1
            self._append({"kind": "recovered", "torn": digest(tail)})

    def _append(self, fields: dict[str, Any]) -> dict[str, Any]:
        rec = {"seq": self.seq + 1, "prev": self.head,
               "at": int(self._clock() * 1000), "gateway": self._gateway,
               **{k: _short(v) for k, v in fields.items() if v not in (None, "", [])}}
        rec["hash"] = _link(rec)
        line = canonical(rec) + b"\n"
        if self._f.write(line) != len(line):
            raise OSError("short write")
        self._end += len(line)
        self.seq, self.head = rec["seq"], rec["hash"]
        return rec

    def write(self, **fields: Any) -> dict[str, Any]:
        """Append one record. Raises if it did not reach the file."""
        with self._lock:
            fcntl.flock(self._f, fcntl.LOCK_EX)
            try:
                self._catch_up()
                return self._append(fields)
            finally:
                fcntl.flock(self._f, fcntl.LOCK_UN)

    def checkpoint(self) -> dict[str, Any]:
        """Where the chain stands now, signed when this node has a key."""
        with self._lock:
            fcntl.flock(self._f, fcntl.LOCK_EX)
            try:
                self._catch_up()
                c = {"gateway": self._gateway, "seq": self.seq, "head": self.head,
                     "at": int(self._clock() * 1000)}
            finally:
                fcntl.flock(self._f, fcntl.LOCK_UN)
        if self._key:
            from eth_account import Account
            sig = Account.sign_message(_message(c), private_key=self._key).signature.hex()
            c["signature"] = sig if sig.startswith("0x") else "0x" + sig
        return c


def _message(c: dict[str, Any]):
    from eth_account.messages import encode_defunct
    return encode_defunct(text="XCP-Journal-v1:" + digest(canonical(
        {k: c[k] for k in ("gateway", "seq", "head", "at")})))


def read(path: str) -> Iterator[tuple[int, bytes]]:
    with open(path, "rb") as f:
        for n, line in enumerate(f, 1):
            yield n, line.rstrip(b"\n")


def verify(path: str, checkpoint: Optional[dict[str, Any]] = None,
           signer: str = "") -> list[str]:
    """Everything wrong with a journal. Empty means intact."""
    problems: list[str] = []
    head, seq, torn, seen = GENESIS, -1, b"", None
    for n, line in read(path):
        rec = _parse(line)
        if rec is None:
            if torn:
                problems.append(f"line {n}: two damaged lines in a row")
            torn = line
            continue
        if torn:
            if rec.get("kind") != "recovered" or rec.get("torn") != digest(torn):
                problems.append(f"line {n - 1}: altered")
            torn = b""
        if rec["prev"] != head or rec["seq"] != seq + 1:
            problems.append(f"line {n}: does not follow the line before it")
        head, seq = rec["hash"], rec["seq"]
        if checkpoint and seq == checkpoint.get("seq"):
            seen = head
    if torn:
        problems.append("the last line is incomplete or altered")
    if checkpoint:
        # A shipped record says where the chain stood just as well.
        checkpoint = {**checkpoint, "head": checkpoint.get("head") or checkpoint.get("hash")}
        if signer:
            from eth_account import Account
            try:
                who = Account.recover_message(_message(checkpoint),
                                              signature=checkpoint["signature"])
            except Exception:                           # noqa: BLE001
                who = ""
            if who.lower() != signer.lower():
                problems.append("the checkpoint was not signed by that signer")
        if checkpoint.get("seq") == -1:
            pass
        elif seen is None:
            problems.append(f"the journal ends at {seq}, before the checkpoint at "
                            f"{checkpoint.get('seq')}: records were removed")
        elif seen != checkpoint.get("head"):
            problems.append("the journal was rewritten since the checkpoint")
    return problems


def main(argv: Optional[list[str]] = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="python -m telemetry.journal")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="check that nothing was changed or removed")
    v.add_argument("file")
    v.add_argument("--checkpoint", help="a saved GET /admin/journal/checkpoint, or "
                   "any one record from your security tool")
    v.add_argument("--signer", default="", help="address the checkpoint must be from")
    s = sub.add_parser("show", help="print one workflow, one agent or the alerts")
    s.add_argument("file")
    s.add_argument("--trace", default="")
    s.add_argument("--agent", default="")
    s.add_argument("--alerts", action="store_true")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "verify":
            if a.signer and not a.checkpoint:
                raise ValueError("--signer needs --checkpoint")
            c = None
            if a.checkpoint:
                with open(a.checkpoint, encoding="utf-8") as f:
                    c = json.load(f)
            bad = verify(a.file, c, a.signer)
            for p in bad:
                print(p)
            print("ALTERED" if bad else "intact" + (
                "" if c else "; without a checkpoint, a cut-off end would not show"))
            return 1 if bad else 0
        for _, line in read(a.file):
            r = _parse(line) or {}
            if ((a.trace and r.get("trace") != a.trace)
                    or (a.agent and r.get("agent") != a.agent)
                    or (a.alerts and r.get("kind") != "alert") or not r):
                continue
            when = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(r["at"] / 1000))
            print(f"{when}Z  {r.get('kind', ''):<9} {r.get('scope', ''):<32} "
                  f"{r.get('purpose', '-'):<18} "
                  f"{r.get('reason') or r.get('outcome') or r.get('status') or ''}")
    except (OSError, ValueError, KeyError) as e:
        print(f"cannot read: {e}")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
