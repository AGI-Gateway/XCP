"""
trust.oauth — certificate-bound OAuth, the proof that opens Heaven.

A vote by the judges says a workflow DESERVES Heaven. It does not say that the
caller on this connection is that workflow. This module supplies the second
half: an access token from an issuer the operator trusts, bound to the client
certificate that is on the TLS connection right now (RFC 8705). A stolen token is
useless without the certificate's private key, and a copied footprint is useless
without both.

WORKS WITH
----------
  · Microsoft Entra ID, through mTLS proof-of-possession tokens. Microsoft had
    this in private preview in December 2026, so a tenant may need enrolling.
  · Any OAuth server that issues RFC 8705 certificate-bound JWT access tokens.

An ordinary Entra bearer token has no `cnf` claim. It is refused here rather than
quietly accepted as something weaker.

WHAT IS CHECKED, ON EVERY CALL
------------------------------
Signature by the issuer's published key, asymmetric algorithms only; issuer,
audience and, for Entra, tenant; not-before, expiry, and a lifetime of at most a
day; and that `cnf.x5t#S256` is the SHA-256 of the certificate on the connection.
Heaven additionally needs a role the identity provider granted.

WHAT IS NOT
-----------
Revocation. A token revoked at the issuer works here until it expires, so keep
lifetimes short. To stop a workflow at once, suspend its purpose or revoke its
session at the gateway.

Status: XCP is a draft proposal.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Optional

ALGORITHMS = ("RS256", "PS256", "ES256")
MAX_LIFETIME = 86400
MAX_TOKEN = 16 * 1024
LEEWAY = 60
DEFAULT_ROLE = "XCP.Heaven"

REFRESH = 3600            # fetch the issuer's keys hourly
RETRY = 60                # and at most once a minute for a key id never seen
FORGET = 86400            # stop trusting keys that could not be re-fetched

_GUID = re.compile(r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")


class OAuthError(Exception):
    pass


@dataclass(frozen=True)
class Grant:
    """What a verified, certificate-bound token established about the caller."""
    issuer: str
    subject: str
    client: str
    human: bool               # a signed-in person is behind the token
    heaven: bool              # the identity provider granted the Heaven role


def thumbprint(der: bytes) -> str:
    """x5t#S256: base64url SHA-256 of the DER certificate, unpadded."""
    return base64.urlsafe_b64encode(hashlib.sha256(der).digest()).rstrip(b"=").decode()


class Keys:
    """The issuer's signing keys, refreshed off the request path."""

    def __init__(self, source: str, clock: Callable[[], float] = time.time) -> None:
        if not (source.startswith("https://") or Path(source).is_file()):
            raise OAuthError(f"signing keys {source!r} must be an https URL or a file")
        self._source, self._clock = source, clock
        self._keys: dict[str, Any] = {}
        self._fetched = self._tried = 0.0
        self._lock = threading.Lock()
        self.refresh()

    def _read(self) -> bytes:
        if not self._source.startswith("https://"):
            return Path(self._source).read_bytes()
        import httpx
        r = httpx.get(self._source, timeout=5, follow_redirects=False)
        r.raise_for_status()
        return r.content

    def refresh(self) -> None:
        import jwt
        with self._lock:
            self._tried = self._clock()
            try:
                found = {}
                for k in json.loads(self._read())["keys"]:
                    if k.get("kid") and k.get("kty") in ("RSA", "EC") \
                            and k.get("use", "sig") == "sig":
                        found[k["kid"]] = jwt.PyJWK(
                            k, algorithm=k.get("alg") or
                            ("RS256" if k["kty"] == "RSA" else "ES256")).key
                if not found:
                    raise ValueError("no signing keys in the document")
                self._keys, self._fetched = found, self._clock()
            except Exception as e:                      # noqa: BLE001
                print(f"[oauth] WARNING: could not read signing keys "
                      f"({type(e).__name__}); tokens signed by unknown keys are "
                      "refused", flush=True)

    def get(self, kid: str) -> Any:
        now = self._clock()
        if now - self._fetched > FORGET:
            self._keys = {}
        key = self._keys.get(kid)
        if (now - self._tried > RETRY
                and (key is None or now - self._fetched > REFRESH)):
            # In the background: a caller must not be able to stall the gateway
            # by inventing key ids. This call is refused and the next succeeds.
            self._tried = now
            threading.Thread(target=self.refresh, daemon=True).start()
        return key


class Verifier:
    def __init__(self, *, issuers: set[str], audience: str, keys: Keys,
                 tenant: str = "", role: str = DEFAULT_ROLE,
                 clock: Callable[[], float] = time.time) -> None:
        if not audience:
            raise OAuthError("XCP_OAUTH_AUDIENCE is required; without it a token "
                             "meant for another service would be accepted")
        if not role:
            raise OAuthError("XCP_OAUTH_HEAVEN_ROLE must not be empty")
        self.issuers, self.audience, self.keys = issuers, audience, keys
        self.tenant, self.role, self._clock = tenant, role, clock

    @property
    def issuer(self) -> str:
        return sorted(self.issuers)[0]

    def verify(self, authorization: str, der: Optional[bytes]) -> Grant:
        """Raise OAuthError unless this token belongs to this connection."""
        import jwt
        scheme, _, token = authorization.partition(" ")
        token = token.strip()
        # RFC 8705 keeps "Bearer"; Entra uses its own scheme for the same thing.
        if scheme.lower() not in ("bearer", "mtls_pop") or not token:
            raise OAuthError("expected a Bearer or mtls_pop token")
        if len(token) > MAX_TOKEN:
            raise OAuthError("token is too large")
        if not der:
            raise OAuthError("no client certificate on this connection")
        try:
            head = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise OAuthError("not a JWT")
        alg, kid = head.get("alg"), head.get("kid")
        if alg not in ALGORITHMS:
            raise OAuthError("signing algorithm is not accepted")
        key = self.keys.get(kid) if isinstance(kid, str) else None
        if key is None:
            raise OAuthError("signed by an unknown key")
        try:
            c = jwt.decode(token, key, algorithms=[alg], audience=self.audience,
                           options={"require": ["exp", "iat", "iss", "aud", "sub"],
                                    # checked below against one clock
                                    "verify_exp": False, "verify_nbf": False,
                                    "verify_iat": False})
        except jwt.InvalidAudienceError:
            raise OAuthError("token is for another audience")
        except (jwt.PyJWTError, TypeError, ValueError):
            raise OAuthError("token signature or claims are invalid")

        if c["iss"] not in self.issuers:
            raise OAuthError("token is from another issuer")
        if self.tenant and c.get("tid") != self.tenant:
            raise OAuthError("token is from another tenant")
        now = self._clock()
        exp, iat, nbf = c["exp"], c["iat"], c.get("nbf", c["iat"])
        if not all(isinstance(t, (int, float)) and not isinstance(t, bool)
                   for t in (exp, iat, nbf)):
            raise OAuthError("token times are malformed")
        if exp <= now - LEEWAY:
            raise OAuthError("token has expired")
        if max(nbf, iat) > now + LEEWAY:
            raise OAuthError("token is not valid yet")
        if exp - iat > MAX_LIFETIME + 2 * LEEWAY:
            raise OAuthError("token lasts longer than a day")

        cnf = c.get("cnf")
        bound = cnf.get("x5t#S256") if isinstance(cnf, dict) else None
        if not isinstance(bound, str):
            raise OAuthError("token is not bound to a certificate")
        if not hmac.compare_digest(bound.rstrip("=").encode(),
                                   thumbprint(der).encode()):
            raise OAuthError("token is bound to a different certificate")

        roles = c.get("roles")
        held = set(r for r in roles if isinstance(r, str)) \
            if isinstance(roles, list) else set()
        scope = c.get("scp", c.get("scope"))
        delegated = set(scope.split()) if isinstance(scope, str) else set()
        # Entra marks a person's token with `scp`; app-only tokens carry `roles`
        # alone. Elsewhere `scope` appears on both, so it proves nothing.
        human = (isinstance(c.get("scp"), str) and bool(c["scp"].strip())
                 and c.get("idtyp") != "app")
        return Grant(issuer=c["iss"], subject=str(c["sub"]),
                     client=str(c.get("azp") or c.get("appid")
                                or c.get("client_id") or ""),
                     human=human, heaven=self.role in held | delegated)

    def metadata(self, resource: str) -> dict[str, Any]:
        """RFC 9728 protected-resource metadata."""
        return {"resource": resource, "authorization_servers": [self.issuer],
                "bearer_methods_supported": ["header"],
                "scopes_supported": [self.role],
                "tls_client_certificate_bound_access_tokens": True}


def check(env: Mapping[str, str], token: str = "", cert: bytes = b"",
          get: Optional[Callable[[str], Any]] = None) -> list[tuple[bool, str]]:
    """
    Ask the identity provider itself whether these settings are right, and judge one
    token as the gateway would. Returns (passed, what was checked) lines.
    """
    import httpx

    def fetch(url: str) -> Any:
        r = httpx.get(url, timeout=10, follow_redirects=False)
        r.raise_for_status()
        return r.json()
    get = get or fetch
    out: list[tuple[bool, str]] = []
    try:
        v = from_env(env)
    except OAuthError as e:
        return [(False, f"settings: {e}")]
    if v is None:
        return [(False, "settings: OAuth is not configured (set XCP_ENTRA_TENANT and "
                        "XCP_OAUTH_AUDIENCE)")]
    out.append((True, f"settings are complete; audience {v.audience}, role {v.role}"))
    issuer = next((i for i in v.issuers if i.endswith("/v2.0")), v.issuer)
    try:
        doc = get(issuer.rstrip("/") + "/.well-known/openid-configuration")
        out.append((doc.get("issuer") == issuer,
                    f"the provider calls itself {doc.get('issuer')!r}; this gateway expects "
                    f"{issuer!r}"))
        source = v.keys._source
        out.append((doc.get("jwks_uri") == source,
                    f"it publishes its keys at {doc.get('jwks_uri')!r}; this gateway reads "
                    f"{source!r}"))
    except Exception as e:                              # noqa: BLE001
        out.append((False, f"could not read the provider's description ({type(e).__name__})"))
    n = len(v.keys._keys)
    out.append((n > 0, f"{n} signing keys were read"))
    if token:
        try:
            g = v.verify("Bearer " + token, cert or None)
            out.append((True, f"the token is good: client {g.client or g.subject}, "
                              f"{'a person' if g.human else 'an app'}"))
            out.append((g.heaven, f"it {'carries' if g.heaven else 'does not carry'} the role "
                                  f"{v.role}, which Heaven needs"))
        except OAuthError as e:
            out.append((False, f"the token would be refused: {e}"))
    return out


def main(argv: Optional[list[str]] = None) -> int:
    import argparse
    import ssl
    ap = argparse.ArgumentParser(prog="python -m trust.oauth")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="test the gateway's OAuth settings against the real "
                                     "identity provider, and a token if you have one")
    c.add_argument("--token-file", help="a file holding one access token; it is never printed")
    c.add_argument("--cert", help="the agent's certificate (PEM) the token is bound to")
    a = ap.parse_args(argv)
    token = Path(a.token_file).read_text().strip() if a.token_file else ""
    cert = ssl.PEM_cert_to_DER_cert(Path(a.cert).read_text()) if a.cert else b""
    lines = check(os.environ, token, cert)
    for ok, what in lines:
        print(("ok    " if ok else "FAIL  ") + what)
    if not token:
        print("note  no token was tried; add --token-file and --cert to try one")
    return 0 if all(ok for ok, _ in lines) else 1


def from_env(env: Optional[Mapping[str, str]] = None) -> Optional[Verifier]:
    """None when OAuth is not configured. Raises when it is half-configured."""
    env = os.environ if env is None else env
    tenant = env.get("XCP_ENTRA_TENANT", "").strip().lower()
    issuer = env.get("XCP_OIDC_ISSUER", "").strip()
    audience = env.get("XCP_OAUTH_AUDIENCE", "").strip()
    jwks = env.get("XCP_OAUTH_JWKS", "").strip()
    role = env.get("XCP_OAUTH_HEAVEN_ROLE", DEFAULT_ROLE).strip()
    if tenant:
        if not _GUID.match(tenant):
            # "common" or a domain name would accept, or be confused with, other
            # tenants; the id is what appears in the token.
            raise OAuthError("XCP_ENTRA_TENANT must be the tenant's id, a GUID")
        if issuer:
            raise OAuthError("set XCP_ENTRA_TENANT or XCP_OIDC_ISSUER, not both")
        base = f"https://login.microsoftonline.com/{tenant}"
        return Verifier(issuers={f"{base}/v2.0", f"https://sts.windows.net/{tenant}/"},
                        audience=audience, tenant=tenant, role=role,
                        keys=Keys(jwks or f"{base}/discovery/v2.0/keys"))
    if not audience and not jwks:
        return None
    if not issuer or not jwks:
        raise OAuthError("OAuth needs XCP_ENTRA_TENANT, or both XCP_OIDC_ISSUER "
                         "and XCP_OAUTH_JWKS")
    return Verifier(issuers={issuer}, audience=audience, role=role, keys=Keys(jwks))


if __name__ == "__main__":
    raise SystemExit(main())
