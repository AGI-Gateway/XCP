"""
trust.vouch — who says who an agent is, when it is not one of the operator's own.

An agent that asks for a certificate at an open door (trust.door) may prove an identity
first. Two kinds are known:

  A DOMAIN. The request is signed with a key the domain publishes on its own HTTPS site,
  so a public certificate authority stands behind the name. This is Web Bot Auth:
  draft-ietf-webbotauth-httpsig-protocol, HTTP Message Signatures (RFC 9421), keys at
  /.well-known/http-message-signatures-directory. Public authorities stopped issuing
  certificates for clients in 2026, so a certificate cannot do this job.

  A PROVIDER'S SIGN-IN. An OpenID Connect token (a JWT) made for this gateway, from an
  issuer the operator lists in XCP_IDENTITY_PROVIDERS:

      {"https://token.actions.githubusercontent.com": "https://gateway.example",
       "https://*.okta.com": "api://xcp",
       "https://login.microsoftonline.com/{tid}/v2.0": "<application id>"}

  The value is the audience; empty means this gateway's own address. `*` stands for
  one or more labels of a host name. `{tid}` stands for the tenant the token names.

WHAT THIS ESTABLISHES, AND WHAT IT DOES NOT
-------------------------------------------
That whoever controls this domain, or this account at this provider, made the request
with this key. Anyone can register a domain or open a tenant, so it is a name to hold
someone to, and not a reason to trust them.

A provider's token is a bearer token: whoever holds it can use it first. Once used here
it is tied to the key it came with and is no use for another.

Keys are fetched from addresses callers name. Only HTTPS on the usual port, only public
addresses, no redirects, a few seconds and 64 KB at most.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from collections import OrderedDict
from typing import Any, Awaitable, Callable, Mapping, Optional
from urllib.parse import urlsplit

DIRECTORY = "/.well-known/http-message-signatures-directory"
TAG = "web-bot-auth"
MAX_AGE = 600                       # seconds a signature may last
LEEWAY = 60
MAX_FETCH = 64 * 1024
MAX_KEYS = 32
KEEP = 600                          # seconds fetched keys are used again
MAX_TOKEN = 16 * 1024
ALGORITHMS = ("RS256", "PS256", "ES256", "EdDSA")
DERIVED = {"@method", "@authority", "@path", "@target-uri"}

Fetch = Callable[[str], Awaitable[bytes]]


class VouchError(Exception):
    pass


def _b64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _u64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def origin(url: str) -> str:
    """https://host, in lower case, or a refusal. No port, no account, no path."""
    try:
        u = urlsplit(url)
        host, port = (u.hostname or "").lower(), u.port
    except ValueError:
        raise VouchError("that is not an address")
    if (u.scheme != "https" or port not in (None, 443) or u.username or u.password
            or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]", host)
            or len(host) > 253):
        raise VouchError("an identity is an https:// address with a full domain name")
    return f"https://{host}"


async def fetch(url: str) -> bytes:
    from federation.peerfetch import peer_client
    import os
    async with peer_client(5.0, bundle=os.getenv("XCP_IDENTITY_CA_BUNDLE", "")) as hc:
        async with hc.stream("GET", url, headers={"Accept": "application/json, */*;q=0.5"}) as r:
            if r.status_code != 200:
                raise VouchError(f"{urlsplit(url).hostname} answered {r.status_code}")
            out = b""
            async for part in r.aiter_bytes():
                out += part
                if len(out) > MAX_FETCH:
                    raise VouchError(f"{urlsplit(url).hostname} sent too much")
            return out


def thumbprint(jwk: Mapping[str, Any]) -> str:
    """RFC 7638 and 8037."""
    want = {"OKP": ("crv", "kty", "x"), "EC": ("crv", "kty", "x", "y"),
            "RSA": ("e", "kty", "n")}[jwk["kty"]]
    return _u64(hashlib.sha256(json.dumps({k: jwk[k] for k in want}, sort_keys=True,
                                          separators=(",", ":")).encode()).digest())


def _check(jwk: Mapping[str, Any], data: bytes, sig: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    try:
        if jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
            ed25519.Ed25519PublicKey.from_public_bytes(_b64(jwk["x"])).verify(sig, data)
            return True
        if jwk.get("kty") == "EC" and jwk.get("crv") == "P-256" and len(sig) == 64:
            ec.EllipticCurvePublicNumbers(
                int.from_bytes(_b64(jwk["x"]), "big"), int.from_bytes(_b64(jwk["y"]), "big"),
                ec.SECP256R1()).public_key().verify(
                    encode_dss_signature(int.from_bytes(sig[:32], "big"),
                                         int.from_bytes(sig[32:], "big")),
                    data, ec.ECDSA(hashes.SHA256()))
            return True
    except (InvalidSignature, ValueError, KeyError, TypeError):
        pass
    return False


# One signature with one label. More would leave open which of them was meant.
_LABEL = r"[a-z*][a-z0-9_.*-]{0,63}"
_INPUT = re.compile(rf'^({_LABEL})=(\(([^()]*)\)((?:;[a-z]+=(?:"[^"\\]*"|\d{{1,12}}))*))$')
_ITEM = re.compile(rf'"([@a-z0-9-]{{1,64}})"(?:;key="({_LABEL})")?')
_PARAM = re.compile(r';([a-z]+)=(?:"([^"\\]*)"|(\d{1,12}))')


def content_digest(body: bytes) -> str:
    return "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode() + ":"


def _base(items: list[tuple[str, str]], params: str, values: Callable[[str, str], str]) -> bytes:
    lines = [f'"{n}"' + (f';key="{k}"' if k else "") + f": {values(n, k)}" for n, k in items]
    return "\n".join([*lines, f'"@signature-params": {params}']).encode()


def sign_request(key: Any, agent: str, *, method: str, authority: str, path: str, body: bytes,
                 now: Optional[int] = None) -> dict[str, str]:
    """Headers that sign a request as `agent` (https://its.domain) with its Ed25519 key."""
    from cryptography.hazmat.primitives import serialization as s
    n = int(time.time()) if now is None else now
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": _u64(key.public_key().public_bytes(
        s.Encoding.Raw, s.PublicFormat.Raw))}
    items = [("@method", ""), ("@authority", ""), ("@path", ""), ("content-digest", ""),
             ("signature-agent", "sig1")]
    dig = content_digest(body)
    params = ("(" + " ".join(f'"{a}"' + (f';key="{k}"' if k else "") for a, k in items) + ")"
              f';created={n};expires={n + 300};keyid="{thumbprint(jwk)}";alg="ed25519";tag="{TAG}"')
    have = {"@method": method, "@authority": authority, "@path": path, "content-digest": dig,
            "signature-agent": f'"{agent}"'}
    sig = key.sign(_base(items, params, lambda a, k: have[a]))
    return {"Content-Digest": dig, "Signature-Agent": f'sig1="{agent}"',
            "Signature-Input": f"sig1={params}",
            "Signature": f"sig1=:{base64.b64encode(sig).decode()}:"}


class Voucher:
    def __init__(self, self_url: str, providers: Optional[Mapping[str, str]] = None, *,
                 get: Fetch = fetch, clock: Callable[[], float] = time.time) -> None:
        self.url, self._get, self._clock = self_url.rstrip("/"), get, clock
        self.authority = urlsplit(self.url).netloc.lower()
        if not self.authority:
            raise VouchError("XCP_NODE_URL must be set, so a proof made for another gateway "
                             "is not taken here")
        self.providers: list[tuple[str, re.Pattern[str], str]] = []
        for issuer, audience in (providers or {}).items():
            if not (isinstance(issuer, str) and issuer.startswith("https://")
                    and isinstance(audience, str) and issuer.count("*") <= 1
                    and ("*" not in issuer or issuer.startswith("https://*."))
                    and len(issuer.split("/")[2].replace("*.", "").split(".")) >= 2):
                raise VouchError(f"XCP_IDENTITY_PROVIDERS: {issuer!r} is not an https:// issuer "
                                 "with at most one *, at the start of its name")
            pat = re.escape(issuer).replace(re.escape("*"), r"[a-z0-9-]+(?:\.[a-z0-9-]+)*") \
                .replace(re.escape("{tid}"), r"(?P<tid>[0-9a-f-]{36})")
            self.providers.append((issuer, re.compile(pat), audience or self.url))
        self._kept: OrderedDict[str, tuple[float, bytes]] = OrderedDict()
        self._used: OrderedDict[bytes, tuple[float, str]] = OrderedDict()

    async def _read(self, url: str) -> Any:
        now = self._clock()
        got = self._kept.get(url)
        if got is None or got[0] <= now:
            try:
                raw = await self._get(url)
            except VouchError:
                raise
            except Exception as e:                      # noqa: BLE001
                raise VouchError(f"{urlsplit(url).hostname} could not be read "
                                 f"({type(e).__name__})")
            got = self._kept[url] = (now + KEEP, raw)
            while len(self._kept) > 1000:
                self._kept.popitem(last=False)
        try:
            doc = json.loads(got[1])
            if not isinstance(doc, dict):
                raise ValueError
            return doc
        except ValueError:
            self._kept.pop(url, None)
            raise VouchError(f"{urlsplit(url).hostname} did not send what was expected")

    async def _keys(self, url: str) -> list[dict[str, Any]]:
        keys = (await self._read(url)).get("keys")
        if not isinstance(keys, list):
            raise VouchError(f"{urlsplit(url).hostname} publishes no keys")
        return [k for k in keys[:MAX_KEYS] if isinstance(k, dict)]

    async def domain(self, method: str, path: str, headers: Mapping[str, str],
                     body: bytes) -> str:
        """The https:// origin that signed this request."""
        m = _INPUT.match(headers.get("signature-input", "").strip())
        if not m:
            raise VouchError("Signature-Input must hold one signature")
        label, params, inner = m[1], m[2], m[3]
        items = [(i[1], i[2] or "") for i in _ITEM.finditer(inner)]
        if " ".join(f'"{n}"' + (f';key="{k}"' if k else "") for n, k in items) != inner \
                or len(set(items)) != len(items):
            raise VouchError("Signature-Input covers something this gateway cannot read")
        pairs = _PARAM.findall(m[4])
        p = {k: s or n for k, s, n in pairs}
        if len(p) != len(pairs):
            raise VouchError("Signature-Input says the same thing twice")
        sig = re.fullmatch(rf"{re.escape(label)}=:([A-Za-z0-9+/=]{{1,200}}):",
                           headers.get("signature", "").strip())
        if not sig:
            raise VouchError("Signature does not match Signature-Input")

        raw = headers.get("signature-agent", "").strip()
        names = [n for n, _ in items]
        if ("signature-agent", label) in items:
            a = re.fullmatch(rf'{re.escape(label)}=("([^"\\]{{1,300}})")', raw)
        elif ("signature-agent", "") in items:          # the older form
            a = re.fullmatch(r'("([^"\\]{1,300})")', raw)
        else:
            raise VouchError("the signature must cover signature-agent")
        if not a:
            raise VouchError("Signature-Agent must name one https:// address")
        who = origin(a[2])
        if "content-digest" not in names or not {"@authority", "@target-uri"} & set(names):
            raise VouchError("the signature must cover content-digest and @authority, or it "
                             "could be used with another key or at another gateway")
        if headers.get("content-digest", "").strip() != content_digest(body):
            raise VouchError("Content-Digest must be the SHA-256 of what was sent")
        if p.get("tag") != TAG:
            raise VouchError(f'the signature must say tag="{TAG}"')
        now = self._clock()
        try:
            made, ends = int(p["created"]), int(p["expires"])
        except (KeyError, ValueError):
            raise VouchError("the signature must say when it was created and expires")
        if made > now + LEEWAY or ends <= now or ends - made > MAX_AGE:
            raise VouchError(f"the signature must be current and last at most {MAX_AGE} seconds")

        def value(name: str, key: str) -> str:
            if name == "signature-agent":
                return a[1]
            if name in DERIVED:
                return {"@method": method, "@authority": self.authority, "@path": path,
                        "@target-uri": self.url + path}[name]
            if name.startswith("@") or key or name not in headers:
                raise VouchError(f"the signature covers {name}, which this gateway cannot check")
            return headers[name].strip()
        data = _base(items, params, value)
        for jwk in await self._keys(who + DIRECTORY):
            try:
                mine = thumbprint(jwk) == p.get("keyid")
            except (KeyError, TypeError):
                continue
            if mine and _check(jwk, data, base64.b64decode(sig[1])):
                return who
        raise VouchError(f"no key that {who} publishes made this signature")

    async def token(self, token: str, key: bytes) -> str:
        """The account this token is for, as issuer#subject. `key` is what it is used for."""
        import jwt
        if not isinstance(token, str) or not 0 < len(token) <= MAX_TOKEN:
            raise VouchError("the token is missing or too large")
        try:
            head = jwt.get_unverified_header(token)
            said = jwt.decode(token, options={"verify_signature": False})
        except jwt.PyJWTError:
            raise VouchError("the token is not a JWT")
        iss, alg = said.get("iss"), head.get("alg")
        found = None
        for _, pat, audience in self.providers:
            hit = pat.fullmatch(iss) if isinstance(iss, str) else None
            if hit and (hit.groupdict().get("tid") in (None, said.get("tid"))):
                found = audience
                break
        if found is None:
            raise VouchError("this gateway does not take sign-ins from that provider")
        if alg not in ALGORITHMS:
            raise VouchError("the token's signing algorithm is not accepted")
        doc = await self._read(iss.rstrip("/") + "/.well-known/openid-configuration")
        if doc.get("issuer") != iss or not str(doc.get("jwks_uri", "")).startswith("https://"):
            raise VouchError("the provider's description does not match the token")
        origin(str(doc["jwks_uri"]))
        jwk = next((k for k in await self._keys(doc["jwks_uri"])
                    if k.get("kid") == head.get("kid") and k.get("use", "sig") == "sig"), None)
        if jwk is None:
            raise VouchError("the token is signed by a key its provider does not publish")
        try:
            c = jwt.decode(token, jwt.PyJWK(jwk, algorithm=alg).key, algorithms=[alg],
                           audience=found, issuer=iss, leeway=LEEWAY,
                           options={"require": ["exp", "iat", "iss", "aud", "sub"]})
        except (jwt.PyJWTError, TypeError, ValueError) as e:
            raise VouchError(f"the token was refused ({type(e).__name__})")
        if c["exp"] - c["iat"] > 86400 + 2 * LEEWAY:
            raise VouchError("the token lasts longer than a day")
        sub = str(c["sub"])
        if not 0 < len(sub) <= 300 or not sub.isprintable():
            raise VouchError("the token names nobody this gateway can write down")
        # By what was signed: the same claims with another spelling of the signature is
        # the same token.
        once = hashlib.sha256(token.rpartition(".")[0].encode()).digest()
        now, use = self._clock(), hashlib.sha256(key).hexdigest()
        if self._used.get(once, (0.0, use))[1] != use:
            raise VouchError("this token was already used for another key")
        if len(self._used) >= 50_000:
            for k in [k for k, (t, _) in self._used.items() if t <= now]:
                del self._used[k]
            if len(self._used) >= 50_000:
                raise VouchError("too many sign-ins; try later")
        self._used[once] = (c["exp"] + LEEWAY, use)
        return f"{iss}#{sub}"


def from_env(env: Mapping[str, str]) -> Voucher:
    raw = env.get("XCP_IDENTITY_PROVIDERS", "").strip()
    try:
        providers = json.loads(raw) if raw else {}
        if not isinstance(providers, dict):
            raise ValueError
    except ValueError:
        raise VouchError('XCP_IDENTITY_PROVIDERS must be like {"https://issuer": "audience"}')
    return Voucher(env.get("XCP_NODE_URL", ""), providers)
