"""
telemetry.watch — signs that an agent is no longer doing what it was sent to do.

XCP never sees a model's reasoning, so it cannot audit intent. It can compare what
an agent does with the purpose a person signed for it, and with what that agent
normally does, and say when they part. That is what this does.

THESE ARE ALERTS, NOT DECISIONS
-------------------------------
Nothing here stops a call. A pattern is a reason for a person to look, and a gate
built on one would be wrong in both directions: refusing honest work, and passing
an attack that stays inside the pattern. What refuses calls is the mandate, the
policy, the tiers and the brakes.

    suspicious-result     a tool's answer contains text that reads as instructions
    acted-after-warning   the agent then used a different tool, within ten minutes
    off-purpose           a call named a purpose that does not cover it
    new-behaviour         a tool this agent never used in its first 50 calls
    many-refusals         five of its last twenty calls were refused

The scan matches known phrasings. A new one gets past it, and an honest document
about prompt injection sets it off.

Status: XCP is a draft proposal.
"""

from __future__ import annotations

import json
import re
import time
import unicodedata
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator

WARY = 600                # seconds a warning hangs over the agent that read it
BASELINE = 50
WINDOW, REFUSED = 20, 5
MAX_SCAN = 1024 * 1024
PIECE, OVERLAP = 32_768, 512
MAX_AGENTS = 10_000

#: Characters that split a word for a pattern and not for a reader.
_HIDDEN = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")


def _strings(v: Any, depth: int = 0) -> Iterator[str]:
    if isinstance(v, str):
        yield v
    elif depth < 50 and isinstance(v, dict):
        for k, x in v.items():
            yield str(k)
            yield from _strings(x, depth + 1)
    elif depth < 50 and isinstance(v, list):
        for x in v:
            yield from _strings(x, depth + 1)


def suspicious(body: bytes) -> list[str]:
    """Which rules a tool's answer matches. Empty means nothing was recognised."""
    if len(body) > MAX_SCAN:
        return ["too_large_to_scan"]
    from security.xcpsec.contentfirewall import scan
    text = body.decode("utf-8", "replace")
    try:
        # Read as the agent will: escapes undone, one string at a time.
        text = "\n".join(_strings(json.loads(text)))
    except (ValueError, RecursionError):
        pass
    text = _HIDDEN.sub("", unicodedata.normalize("NFKC", text))
    # Padding cannot push the halves of a phrase into different pieces.
    text = "\n".join(filter(None, (" ".join(x.split()) for x in text.split("\n"))))
    # In pieces, because a pattern holds every other thread while it runs. Pieces
    # overlap, and "x" keeps the start of one from looking like the start of a line.
    return sorted({d.rule for i in range(0, len(text), PIECE)
                   for d in scan(("x" if i else "") + text[i:i + PIECE + OVERLAP]).detections})


@dataclass
class _Agent:
    calls: int = 0
    known: set = field(default_factory=set)
    recent: deque = field(default_factory=lambda: deque(maxlen=WINDOW))
    warned_at: float = 0.0
    warned_by: str = ""
    told: set = field(default_factory=set)


class Watch:
    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._agents: OrderedDict[str, _Agent] = OrderedDict()

    def _of(self, agent: str) -> _Agent:
        a = self._agents.setdefault(agent, _Agent())
        self._agents.move_to_end(agent)
        while len(self._agents) > MAX_AGENTS:
            self._agents.popitem(last=False)
        return a

    def called(self, agent: str, target: str, stated: str = "",
               purpose: str = "") -> list[tuple[str, str]]:
        """A permitted call. `stated` is the purpose named, `purpose` the one served."""
        a, now, out = self._of(agent), self._clock(), []
        if a.warned_by and now - a.warned_at <= WARY:
            if target != a.warned_by:
                out.append(("acted-after-warning",
                            f"used {target} after a suspicious result from "
                            f"{a.warned_by}"))
                a.warned_by = ""
        else:
            a.warned_by = ""
        if stated and not purpose and (stated, target) not in a.told:
            if len(a.told) < 1000:
                a.told.add((stated, target))
            out.append(("off-purpose", f"named {stated}, which does not cover {target}"))
        if target not in a.known:
            if a.calls >= BASELINE:
                out.append(("new-behaviour",
                            f"first use of {target} after {a.calls} calls"))
            if len(a.known) < 1000:
                a.known.add(target)
        a.calls += 1
        a.recent.append(False)
        return out

    def refused(self, agent: str) -> list[tuple[str, str]]:
        a = self._of(agent)
        a.recent.append(True)
        n = sum(a.recent)
        if n < REFUSED:
            return []
        a.recent.clear()                      # say it once, then count afresh
        return [("many-refusals", f"{n} of its recent calls were refused")]

    def answered(self, agent: str, target: str,
                 rules: list[str]) -> list[tuple[str, str]]:
        if not rules:
            return []
        a = self._of(agent)
        a.warned_at, a.warned_by = self._clock(), target
        return [("suspicious-result", f"{target} returned {', '.join(rules)}")]
