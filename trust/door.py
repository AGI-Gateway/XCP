"""
trust.door — a way in for agents that nobody vouches for.

The production profile asks who signed an agent's certificate, and refuses an agent
that has none. That is right for an organisation's own agents and wrong for a public
gateway. With XCP_OPEN_DOOR set, the gateway signs a certificate for anyone who asks,
by itself and for a day:

    xcp join https://gateway.example          # makes a key, asks, keeps the answer

WHAT THE CERTIFICATE SAYS
-------------------------
That the same key is calling as before. Nothing else: not who it is, not that it is
honest. So its holder stands in HELL, at agent tier A0. It reaches only what the
operator placed in Hell (XCP_REACH), and its first conflict ends it. Every other check
on a call is the same as for anyone else.

WHAT KEEPS THE DOOR FROM BEING A HOLE
-------------------------------------
  · A caller who can have as many certificates as it likes is metered by its address,
    not by its certificate, and may ask for a few an hour. That holds with an identity
    too: whoever owns a domain can make any number of names under it.
  · There is a most that can be valid at once, for all addresses together.
  · Names in the request are ignored. The gateway picks the only one.
  · A domain or an account can be barred, and its certificates stop at once.
  · The authority is this gateway's own. Another gateway does not accept what it signed,
    and an operator's own agents keep their own authority.

THE WAY UP TO HEARTH
--------------------
An agent that proves a domain or a provider's sign-in as it asks (trust.vouch), and says
what its work is for, stands in Hearth instead. The proof is its organisation's own, so
nobody at the gateway has to approve it. The identity is written in the certificate and
sent to every tool the agent calls. The purpose is a purpose record (trust.purpose)
without the three fields only the gateway can fill in: id, agents and notAfter.

A kill ends the certificate, not the person behind it, who can ask for another. What
that costs them is one of the few they get an hour.

Needs `cryptography`. The key stays in the directory XCP_OPEN_DOOR names.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import secrets
import sys
import threading
import time
from collections import OrderedDict, deque
from pathlib import Path
from urllib.parse import quote, unquote
from typing import Any, Callable, Optional

HOURS = 24
PER_HOUR = 10               # certificates for one address
PER_HOUR_KNOWN = 100        # and for one address whose callers prove an identity
PURPOSES = 5_000            # held at once
MOST = 20_000               # valid at once, for everyone together
MAX_CSR = 8 * 1024
NAME = "XCP open door"
CA_DAYS, CA_RENEW_DAYS = 1825, 60


#: What an agent may not say about its own purpose: the gateway decides these.
GIVEN = {"id", "agents", "notAfter", "signature"}


class DoorError(Exception):
    def __init__(self, why: str, status: int = 400) -> None:
        super().__init__(why)
        self.status = status


def _uri(name: str) -> str:
    """A name as a certificate can hold it: ASCII, and the same name back again."""
    return quote(name, safe="/:#@|=,;+!$&'()*~")


def _keep(path: Path, data: bytes, mode: int) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def prepare(where: str, also: str = "") -> str:
    """
    Make the authority if there is none, or if it is about to lapse. Returns the bundle
    TLS should trust: this authority, and the operator's own in `also`.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as s
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    d = Path(where)
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    pem, key = d / "ca.pem", d / "ca.key"
    now = dt.datetime.now(dt.timezone.utc)
    fresh = False
    if pem.exists() and key.exists():
        left = x509.load_pem_x509_certificate(pem.read_bytes()).not_valid_after_utc - now
        fresh = left > dt.timedelta(days=CA_RENEW_DAYS)
    if not fresh:
        k = ec.generate_private_key(ec.SECP256R1())
        # A name of its own each time, so that two authorities are never confused.
        n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                          f"{NAME} {secrets.token_hex(4)}")])
        ski = x509.SubjectKeyIdentifier.from_public_key(k.public_key())
        c = (x509.CertificateBuilder().subject_name(n).issuer_name(n)
             .public_key(k.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(now - dt.timedelta(minutes=5))
             .not_valid_after(now + dt.timedelta(days=CA_DAYS))
             .add_extension(x509.BasicConstraints(True, 0), True)
             .add_extension(x509.KeyUsage(False, False, False, False, False, True, False,
                                          False, False), True)
             .add_extension(ski, False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski),
                            False)
             .sign(k, hashes.SHA256()))
        _keep(key, k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()),
              0o600)
        _keep(pem, c.public_bytes(s.Encoding.PEM), 0o644)
    bundle = pem.read_bytes()
    if also:
        bundle += b"\n" + Path(also).read_bytes()
    _keep(d / "bundle.pem", bundle, 0o644)
    return str(d / "bundle.pem")


class Door:
    """Signs certificates, and remembers which callers hold one and who they proved to be."""

    def __init__(self, where: str, *, clock: Callable[[], float] = time.time,
                 per_hour: int = PER_HOUR, most: int = MOST) -> None:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization as s
        d = Path(where)
        try:
            self._ca = x509.load_pem_x509_certificate((d / "ca.pem").read_bytes())
            self._key = s.load_pem_private_key((d / "ca.key").read_bytes(), None)
        except (OSError, ValueError) as e:
            raise DoorError(f"{where} holds no authority ({type(e).__name__}); "
                            "entrypoint.sh makes one")
        if self._key.public_key() != self._ca.public_key():
            raise DoorError(f"the key and the certificate in {where} do not belong together")
        self._clock, self._per_hour, self._most = clock, per_hour, most
        self._lock = threading.Lock()
        self._asked: OrderedDict[str, deque] = OrderedDict()
        self._held: dict[str, tuple[float, str]] = {}   # footprint -> lapses, identity
        self._dir = d
        self._barred: dict[str, str] = self._load("barred.json", dict)

    def _load(self, name: str, kind: type) -> Any:
        try:
            got = json.loads((self._dir / name).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return kind()
        except (OSError, ValueError) as e:
            raise DoorError(f"{self._dir / name} is unreadable ({type(e).__name__})")
        if not isinstance(got, kind):
            raise DoorError(f"{self._dir / name} does not hold what it should")
        return got

    # ── who may not come in ──
    def bar(self, name: str, reason: str) -> None:
        """Refuse this identity from now on, and everything it already holds."""
        with self._lock:
            barred = {**self._barred, name: reason}
            _keep(self._dir / "barred.json", json.dumps(barred, indent=1).encode(), 0o600)
            self._barred = barred

    def unbar(self, name: str) -> bool:
        with self._lock:
            if name not in self._barred:
                return False
            barred = {k: v for k, v in self._barred.items() if k != name}
            _keep(self._dir / "barred.json", json.dumps(barred, indent=1).encode(), 0o600)
            self._barred = barred
            return True

    def barred(self, footprint: str) -> bool:
        return bool(self._barred) and self._is_barred(self.identity(footprint))

    def _is_barred(self, name: str) -> bool:
        """By itself, by its provider, or by a domain it is under."""
        issuer = name.partition("#")[0]
        host = "." + issuer.partition("://")[2].partition("/")[0]
        return bool(name) and any(
            b in (name, issuer) or host.endswith("." + b.partition("://")[2])
            for b in self._barred)

    # ── what the work is for ──
    def purposes(self) -> list[dict[str, Any]]:
        """Those kept from before a restart, if their certificates still run."""
        now = self._clock()
        return [r for r in self._load("purposes.json", list)
                if isinstance(r, dict) and r.get("notAfter", 0) > now]

    def keep_purposes(self, records: list[dict[str, Any]]) -> None:
        with self._lock:
            _keep(self._dir / "purposes.json", json.dumps(records).encode(), 0o600)

    def purpose(self, said: Any, got: dict[str, Any]) -> dict[str, Any]:
        """A whole purpose record from what an agent said and what it was given."""
        from trust.purpose import problems
        if not isinstance(said, dict):
            raise DoorError("the purpose must be an object")
        mine = sorted(GIVEN & set(said))
        if mine:
            raise DoorError(f"leave {', '.join(mine)} out of the purpose; the gateway sets them")
        rec = {**said, "id": "p-" + got["footprint"][2:18], "agents": [got["footprint"]],
               "notAfter": got["notAfter"]}
        bad = problems(rec, int(self._clock()))
        if bad:
            raise DoorError("the purpose is not complete: " + "; ".join(bad[:5]))
        return rec

    def _prune(self, now: float) -> None:
        self._held = {f: h for f, h in self._held.items() if h[0] > now}
        for a in [a for a, q in self._asked.items() if not q or q[-1] <= now - 3600]:
            del self._asked[a]

    @staticmethod
    def key_of(csr_pem: Any) -> bytes:
        """The public key a request is for, in DER. What a proof is tied to."""
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization as s
        try:
            return x509.load_pem_x509_csr(csr_pem.encode()).public_key().public_bytes(
                s.Encoding.DER, s.PublicFormat.SubjectPublicKeyInfo)
        except Exception:                               # noqa: BLE001
            raise DoorError("send a certificate signing request as PEM text in `csr`")

    def issue(self, csr_pem: Any, address: str, name: str = "") -> dict[str, Any]:
        """
        A certificate for the key in this request, or a DoorError with a status. `name` is
        an identity somebody has just proved (trust.vouch).
        """
        from cryptography import x509
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives import hashes, serialization as s
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
        from protocol.hashing import digest
        if not isinstance(csr_pem, str) or not 0 < len(csr_pem) <= MAX_CSR:
            raise DoorError("send a certificate signing request as PEM text in `csr`")
        try:
            csr = x509.load_pem_x509_csr(csr_pem.encode())
            key = csr.public_key()
            good = csr.is_signature_valid
        except (ValueError, TypeError, UnsupportedAlgorithm):
            raise DoorError("that is not a certificate signing request this gateway can read")
        if not good:
            raise DoorError("the request is not signed by the key it names")
        if not (isinstance(key, ed25519.Ed25519PublicKey)
                or (isinstance(key, ec.EllipticCurvePublicKey)
                    and isinstance(key.curve, (ec.SECP256R1, ec.SECP384R1)))
                or (isinstance(key, rsa.RSAPublicKey) and 2048 <= key.key_size <= 4096)):
            raise DoorError("the key must be P-256, P-384, Ed25519, or RSA of 2048 to 4096 bits")

        if self._is_barred(name):
            raise DoorError("this gateway's operator has barred that identity", 403)
        now = self._clock()
        most = PER_HOUR_KNOWN if name else self._per_hour
        address = f"known {address}" if name else address
        with self._lock:
            q = self._asked.setdefault(address, deque())
            while q and q[0] <= now - 3600:
                q.popleft()
            if len(q) >= most:
                raise DoorError(f"{most} certificates an hour is the most for one "
                                "caller; use the one you have", 429)
            if len(self._held) >= self._most or len(self._asked) > self._most:
                self._prune(now)
                if len(self._held) >= self._most:
                    raise DoorError("this gateway has signed as many certificates as it "
                                    "will; try later", 503)
                q = self._asked.setdefault(address, q)
            q.append(now)

        start = dt.datetime.fromtimestamp(int(now), dt.timezone.utc)
        end = start + dt.timedelta(hours=HOURS)
        b = x509.CertificateBuilder()
        if name:
            b = b.add_extension(x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier(_uri(name))]), False)
        c = (b.subject_name(x509.Name([x509.NameAttribute(
                 NameOID.COMMON_NAME, "open-" + secrets.token_hex(8))]))
             .issuer_name(self._ca.subject).public_key(key)
             .serial_number(x509.random_serial_number())
             .not_valid_before(start - dt.timedelta(minutes=5)).not_valid_after(end)
             .add_extension(x509.BasicConstraints(False, None), True)
             .add_extension(x509.KeyUsage(True, False, False, False, False, False, False,
                                          False, False), True)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(key), False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                 self._ca.public_key()), False)
             .sign(self._key, hashes.SHA256()))
        fp = digest(c.public_bytes(s.Encoding.DER))
        with self._lock:
            self._held[fp] = (end.timestamp(), name)
        return {"certificate": c.public_bytes(s.Encoding.PEM).decode(), "footprint": fp,
                "notAfter": int(end.timestamp()), "tier": "hell", "identity": name}

    def holds(self, footprint: str) -> bool:
        """This footprint is a certificate the door signed, as far as it remembers."""
        return self._held.get(footprint.lower(), (0.0, ""))[0] > self._clock()

    def identity(self, footprint: str) -> str:
        """Who the holder proved to be when it asked, or ''."""
        until, name = self._held.get(footprint.lower(), (0.0, ""))
        return name if until > self._clock() else ""

    def signed(self, der: Optional[bytes]) -> bool:
        """
        The door signed this certificate. Asked when a session opens, which is also how
        it remembers after a restart. TLS has already checked the dates.
        """
        if not der:
            return False
        from cryptography import x509
        from cryptography.exceptions import InvalidSignature
        from protocol.hashing import digest
        c = x509.load_der_x509_certificate(der)
        if c.issuer != self._ca.subject:
            return False
        try:
            c.verify_directly_issued_by(self._ca)
        except (ValueError, TypeError, InvalidSignature):
            return False
        try:
            san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            name = unquote(san.get_values_for_type(x509.UniformResourceIdentifier)[0])
        except (x509.ExtensionNotFound, IndexError):
            name = ""
        with self._lock:
            self._held[digest(der)] = (c.not_valid_after_utc.timestamp(), name)
        return True


if __name__ == "__main__":                      # entrypoint.sh, before TLS starts
    try:
        print(prepare(os.environ["XCP_OPEN_DOOR"], os.getenv("XCP_CLIENT_CA_BUNDLE", "")))
    except (OSError, ValueError, KeyError) as e:
        print(f"XCP_OPEN_DOOR is unusable: {e}", file=sys.stderr)
        raise SystemExit(1)
