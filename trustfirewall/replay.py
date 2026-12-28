"""
trustfirewall.replay — a credential for a call that changes something works once.

A credential is bound to one exact call, and the same call sent twice is still that call:
two payments. Verifying needs no memory; refusing the second one does. Found by external
review (XCP-EA-02).

`Memory` serves ONE process. Several firewalls that share agents need one memory between
them, or each lets the same credential through once: use `Shared`, on the Redis that
XCP_SHARED_STATE names. If it cannot be asked, the call is refused.

Status: XCP is a draft proposal.
"""
from __future__ import annotations

import threading
import time
from typing import Any, Callable, Protocol


class ReplayStore(Protocol):
    def first(self, name: str, until: int) -> bool:
        """Take this name until then. False if it was taken. One step, never two."""


class Memory:
    def __init__(self, *, most: int = 1_000_000,
                 clock: Callable[[], float] = time.time) -> None:
        self._until: dict[str, int] = {}
        self._most, self._clock, self._lock = most, clock, threading.Lock()

    def first(self, name: str, until: int) -> bool:
        with self._lock:
            now = self._clock()
            if self._until.get(name, -1) >= now:
                return False
            if len(self._until) >= self._most:
                self._until = {k: t for k, t in self._until.items() if t >= now}
                if len(self._until) >= self._most:
                    return False                        # full: refuse, do not forget one
            self._until[name] = until
            return True


class Shared:
    """`store` is a trust.shared.Store. An error while asking is the caller's to refuse."""

    def __init__(self, store: Any) -> None:
        self._store = store

    def first(self, name: str, until: int) -> bool:
        return self._store.first(name, until)


__all__ = ["Memory", "ReplayStore", "Shared"]
