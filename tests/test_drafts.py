"""
test_drafts.py — the Internet-Drafts say what the code does.

    python tests/test_drafts.py
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
RFC = ROOT / "rfc"
SEGMENT = "draft-agigateway-agentproto-xcp-00"
ENVELOPE = "draft-xcp-trust-envelope-01"
ADDRESSES = "draft-agigateway-agent-addresses-00"


def _codec(what: str) -> str:
    r = subprocess.run([sys.executable, str(RFC / "xcp_segment.py"), what],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-500:]
    return r.stdout


def test_the_codec_passes_its_own_checks():
    _codec("selftest")


def test_the_draft_prints_the_vectors_the_codec_makes():
    assert _codec("vectors").strip() in (RFC / f"{SEGMENT}.xml").read_text()


def test_each_text_comes_from_its_source():
    words = lambda s: set(re.findall(r"[a-z]{6,}", s.lower()))     # noqa: E731
    for name in (SEGMENT, ENVELOPE, ADDRESSES):
        xml, txt = ((RFC / f"{name}{e}").read_text() for e in (".xml", ".txt"))
        assert f'docName="{name}"' in xml and name in txt
        body = re.sub(r"<[^>]+>", " ", xml[xml.index("<abstract>"):xml.index("<back>")])
        missing = words(body) - words(re.sub(r"-\n\s*", "", txt)) - words(txt)
        assert len(missing) < 5, f"{name}.txt is older than its source: {sorted(missing)[:9]}"


def test_the_binding_digest_is_the_one_described():
    from protocol.hashing import digest
    from trustfirewall.stateless import bind_digest
    as_written = '{"b":"%s","m":"tools/call","n":"search"}' % digest(b"body")
    assert bind_digest("tools/call", "search", b"body") == digest(as_written.encode())


def test_mandates_and_credentials_have_the_members_described():
    from protocol import mandate
    from trustfirewall.stateless import mint
    text = (RFC / f"{ENVELOPE}.txt").read_text()
    m = mandate.sign("0x" + "11" * 32, agent="0x" + "ab" * 32, scope=["mcp:tools/a"],
                     not_after=2 ** 31, mandate_id="m")
    c = mint("0x" + "11" * 32, agent_id=1, chain_id=1, footprint="0x" + "ab" * 32, tier="A0xH0",
             mcp_method="tools/call", mcp_name="a", body=b"")
    import base64
    raw = c.to_header()
    names = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
    for name in [*m, *names]:
        assert f'"{name}"' in text, f"the draft does not mention {name}"


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and callable(f)]
    failed = 0
    for name, fn in tests:
        try:
            fn(); print(f"  PASS {name}")
        except Exception as e:                          # noqa: BLE001
            print(f"  FAIL {name}: {e}"); failed += 1
    print(f"\n{len(tests) - failed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
