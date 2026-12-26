"""
telemetry.tracing — one trace id for a workflow, across agents, gateways and tools.

W3C Trace Context (`traceparent`), so whatever an organisation already uses to
follow a request follows this one. An agent that sends one keeps it; an agent that
does not gets one, and reads it back from XCP-Trace-Id.

The id comes from the caller, so it says which calls CLAIM to belong together. Who
made them is the certificate in the journal, never the trace.
"""

from __future__ import annotations

import re
import secrets
from contextvars import ContextVar
from dataclasses import dataclass

_HEADER = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")


@dataclass(frozen=True)
class Trace:
    id: str
    span: str
    parent: str = ""
    flags: str = "01"

    @property
    def header(self) -> str:
        return f"00-{self.id}-{self.span}-{self.flags}"


def begin(traceparent: str = "") -> Trace:
    """This gateway's step in the caller's trace, or in a new one."""
    m = _HEADER.match(traceparent.strip())
    if m and int(m[1], 16) and int(m[2], 16):
        return Trace(m[1], secrets.token_hex(8), m[2], m[3])
    return Trace(secrets.token_hex(16), secrets.token_hex(8))


#: The trace of the call being handled, for whatever sends the next request on.
current: ContextVar[Trace | None] = ContextVar("xcp_trace", default=None)
