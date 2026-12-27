"""
protocol.pq — what here would survive a quantum computer, and what would not.

Two threats, on two clocks:

  · RECORDED NOW, READ LATER. Traffic captured today opens on the day the machine exists.
    Key agreement and sealed credentials need fixing before that day, so: now.
  · FORGED LATER. A signature is only as good as its scheme on the day it is checked.
    What is signed today and believed for years (journals, receipts, purposes, tool lists)
    has the same deadline. What proves someone is there at this moment (a TLS certificate,
    an OAuth token) is safe until the machine exists.

XCP_PQ=require enforces the first and the long-lived half of the second, and refuses to
start where it cannot. It cannot vouch for what others sign or run, so `report` names that.

    python -m protocol.pq          the state of this machine and its settings

Status: XCP is a draft proposal.
"""
from __future__ import annotations

import functools
import os
import ssl
from typing import Any, Mapping, Optional

from .signing import SigningError, is_hybrid, required

#: Lists of who may sign, by setting.
LISTS = ("XCP_MANDATE_SIGNERS", "XCP_APPROVERS", "XCP_PURPOSE_SIGNERS", "XCP_JUDGES",
         "XCP_TOOL_APPROVERS", "XCP_CLUSTER_AUTHORITY")
#: Key agreement a quantum computer breaks. All must be refused.
_CURVES = ("X25519", "prime256v1", "secp384r1", "secp521r1", "X448")


@functools.lru_cache(1)
def _throwaway() -> str:
    """A certificate that no one will trust, for the self-test."""
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as s
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "self-test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    pem = (key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
           + cert.public_bytes(s.Encoding.PEM))
    if hasattr(os, "memfd_create"):         # a container may have nowhere to write
        fd = os.memfd_create("xcp-self-test")
        os.write(fd, pem)
        return f"/proc/self/fd/{fd}"
    import tempfile
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pem") as f:
        f.write(pem)
    return f.name


def _handshake(curve: str = "", server_only: str = "") -> bool:
    """Whether a client offering only this curve (or the defaults) can connect to us."""
    there = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    there.load_cert_chain(_throwaway())
    here = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    here.check_hostname, here.verify_mode = False, ssl.CERT_NONE
    if curve:
        here.set_ecdh_curve(curve)
    if server_only:
        there.set_ecdh_curve(server_only)
    a, b = ssl.MemoryBIO(), ssl.MemoryBIO()
    ends = [here.wrap_bio(a, b), there.wrap_bio(b, a, server_side=True)]
    done = [False, False]
    for _ in range(8):
        for i, end in enumerate(ends):
            try:
                end.do_handshake()
                done[i] = True
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLError:
                return False
    return all(done)


def classical_tls() -> str:
    """Why this process may still agree keys with a curve alone, or ''. Tried, not assumed."""
    if ssl.OPENSSL_VERSION_INFO < (3, 5):
        return f"{ssl.OPENSSL_VERSION} has no post-quantum key agreement; 3.5 is needed"
    try:
        if not _handshake():
            return "no TLS connection can be made at all"
        for c in _CURVES:
            if _handshake(c) or _handshake(server_only=c):
                return (f"TLS still accepts {c} alone. Start with ./entrypoint.sh, or set "
                        "OPENSSL_CONF to protocol/openssl-pq.cnf")
    except (ValueError, OSError) as e:
        return f"the TLS self-test failed ({e})"
    finally:
        try:
            f = _throwaway()
            if f.startswith("/proc/self/fd/"):
                os.close(int(f.rsplit("/", 1)[1]))
            else:
                os.unlink(f)
        except OSError:
            pass
        _throwaway.cache_clear()
    return ""


def problems(env: Optional[Mapping[str, str]] = None) -> list[str]:
    """What XCP_PQ=require cannot be true with. Empty when it is not asked for."""
    if not required():
        return []
    e = os.environ if env is None else env
    out = []
    why = classical_tls()
    if why:
        out.append(why)
    for k in LISTS:
        out += [f"{k}: {w.strip()} has no post-quantum key" for w in e.get(k, "").split(",")
                if w.strip() and not is_hybrid(w)]
    for k in ("XCP_NODE_KEY",):
        if e.get(k) and "+" not in e[k]:
            out.append(f"{k} is not a hybrid key: python -m protocol.signing upgrade")
    return out


def _certificate(path: str) -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import mldsa
    try:
        with open(path, "rb") as f:
            key = x509.load_pem_x509_certificate(f.read()).public_key()
    except Exception as e:                              # noqa: BLE001
        return f"cannot be read ({type(e).__name__})"
    kinds = (mldsa.MLDSA44PublicKey, mldsa.MLDSA65PublicKey, mldsa.MLDSA87PublicKey)
    return "ready" if isinstance(key, kinds) else "classical: safe until the machine exists"


def report(env: Optional[Mapping[str, str]] = None) -> list[tuple[str, str]]:
    """What is in use and how it stands."""
    e = os.environ if env is None else env
    rows: list[tuple[str, str]] = []
    why = classical_tls()
    if ssl.OPENSSL_VERSION_INFO < (3, 5):
        rows.append(("TLS key agreement", "NOT READY: " + why))
    else:
        rows.append(("TLS key agreement", "ready: hybrid only" if not why else
                     "ready: hybrid where the other side can, a curve alone where not"))
    for k in LISTS:
        who = [w for w in e.get(k, "").split(",") if w.strip()]
        n = sum(map(is_hybrid, who))
        if who:
            rows.append((k, "ready" if n == len(who) else
                         f"NOT READY: {len(who) - n} of {len(who)} have no post-quantum key"))
    if e.get("XCP_NODE_KEY"):
        rows.append(("XCP_NODE_KEY", "ready" if "+" in e["XCP_NODE_KEY"] else
                     "NOT READY: journal checkpoints and node records are classical"))
    if e.get("XCP_TLS_CERT"):
        rows.append(("this gateway's certificate", _certificate(e["XCP_TLS_CERT"])))
    if e.get("XCP_OAUTH_AUDIENCE") or e.get("XCP_OAUTH_JWKS"):
        rows.append(("OAuth tokens", "classical, signed by your identity provider: "
                                     "safe until the machine exists"))
    if "http://" in e.get("XCP_UPSTREAMS", ""):
        rows.append(("XCP_UPSTREAMS", "NOT READY: some are reached without TLS, so there is "
                                      "nothing to break"))
    if e.get("XCP_VERIFY_URL"):
        rows.append(("verifier, if it reads a chain", "classical: Ethereum itself is not post-quantum"))
    return rows


def main() -> int:
    bad = False
    for what, state in report():
        print(f"{what:32} {state}")
        bad |= state.startswith("NOT")
    try:
        for p in problems():
            print("refused by XCP_PQ=require:", p)
            bad = True
    except SigningError as e:
        print(e)
        bad = True
    return int(bad)


if __name__ == "__main__":
    raise SystemExit(main())
