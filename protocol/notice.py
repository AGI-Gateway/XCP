"""
protocol.notice — where a service says what it keeps about its callers.

One address, XCP_PRIVACY_NOTICE, for a gateway and for a directory. It is printed for
people to open, so anything but a plain https:// address stops the start.
"""
from __future__ import annotations

import os
from typing import Mapping
from urllib.parse import urlsplit


def is_notice(url: object) -> bool:
    """An https:// address with a host, and nothing in it that a terminal would act on."""
    if not isinstance(url, str) or len(url) > 500 or not url.isascii() or not url.isprintable():
        return False
    try:
        u = urlsplit(url)
        return u.scheme == "https" and bool(u.hostname) and not u.username and " " not in url
    except ValueError:
        return False


def privacy_notice(env: Mapping[str, str] = os.environ) -> str:
    url = env.get("XCP_PRIVACY_NOTICE", "").strip()
    if url and not is_notice(url):
        raise RuntimeError("XCP_PRIVACY_NOTICE must be an https:// address")
    return url
