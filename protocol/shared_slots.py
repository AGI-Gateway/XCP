"""
Calls in flight, counted once for every copy of a generated wrapper.

connectors.wrap copies this class into the wrappers it writes, so it depends on
nothing here. The slots are leases in Redis: a copy that dies gives its back.
"""
from __future__ import annotations

import os

_SLOTS = """
local t = redis.call('TIME'); local now = tonumber(t[1]) + tonumber(t[2]) / 1e6
for i = 1, 2 do
  redis.call('ZREMRANGEBYSCORE', KEYS[i], '-inf', now)
  if redis.call('ZCARD', KEYS[i]) >= tonumber(ARGV[i]) then return 0 end
end
for i = 1, 2 do
  redis.call('ZADD', KEYS[i], now + tonumber(ARGV[3]), ARGV[4])
  redis.call('EXPIRE', KEYS[i], tonumber(ARGV[3]) + 1)
end
return 1
"""


class SharedSlots:
    """`name` is the wrapper's; its copies share it and other wrappers do not."""
    LEASE = 300

    def __init__(self, url: str, name: str, per_agent: int, in_all: int) -> None:
        import redis.asyncio as redis
        from redis.asyncio.retry import Retry
        from redis.backoff import NoBackoff
        self._r = redis.from_url(url, socket_timeout=2, socket_connect_timeout=1,
                                 health_check_interval=15, retry=Retry(NoBackoff(), 0))
        self._at, self._limits = "{xcp-wrapper}:" + name, (in_all, per_agent)

    async def take(self, caller: str) -> str:
        """An id to give back, or '' if there is no room. Raises if Redis is away."""
        lease = os.urandom(12).hex()
        ok = await self._r.eval(_SLOTS, 2, self._at, f"{self._at}:{caller}", *self._limits,
                                self.LEASE, lease)
        return lease if ok else ""

    async def give(self, caller: str, lease: str) -> None:
        try:
            async with self._r.pipeline(transaction=False) as p:
                await p.zrem(self._at, lease).zrem(f"{self._at}:{caller}", lease).execute()
        except Exception:                               # noqa: BLE001
            pass                                        # the lease runs out by itself
