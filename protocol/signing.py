"""
protocol.signing — one place where XCP signs, and where it reads who signed.

A large enough quantum computer breaks secp256k1, the curve every XCP signature used:
from one signature it works out the key and signs whatever it likes. Mandates, approvals,
purposes, judgments, tool lists, journals and receipts all rest on that.

A HYBRID KEY is two keys used together: secp256k1 as before, and ML-DSA-65 (FIPS 204),
which no known quantum attack breaks. Both sign the same bytes and both must hold. If
either scheme falls, the other still stands.

    key        0x<secret>+mldsa65:0x<seed>
    who        0x<address>+mldsa65:0x<digest of the ML-DSA public key>
    signature  mldsa65:<base64url of 65 + 1952 + 3309 bytes>

A classical key, signature and address look as they always did and still work.

NO STRIPPING. Who signed is one name that includes the ML-DSA key. A document with that
half cut off was signed by the plain address, which is somebody else: not on the list, not
the delegator it names. So whoever is listed as a hybrid is held to it, with no setting.

XCP_PQ=require refuses every signature that is not hybrid, wherever one is read.

    python -m protocol.signing keygen             a new hybrid key
    XCP_KEY=0x… python -m protocol.signing upgrade     the same address, as a hybrid
    XCP_KEY=…   python -m protocol.signing who         the name to put on a list

Status: XCP is a draft proposal.
"""
from __future__ import annotations

import base64
import os
import re
from typing import Any, Iterable, Optional

from .hashing import digest

MARK = "+mldsa65:"
PREFIX = "mldsa65:"
#: Signed along with the message, so that no other use of the key can be passed off as XCP.
CONTEXT = b"XCP"
CLASSICAL, PUBLIC, SIGNATURE = 65, 1952, 3309
#: The longest signature worth reading.
MAX_TEXT = len(PREFIX) + -(-(CLASSICAL + PUBLIC + SIGNATURE) * 4 // 3)

ADDRESS = re.compile(r"^0x[0-9a-f]{40}$")
HYBRID = re.compile(r"^0x[0-9a-f]{40}\+mldsa65:0x[0-9a-f]{64}$")
_SECRET = re.compile(r"^(?:0x)?[0-9a-fA-F]{64}$")


class SigningError(ValueError):
    pass


class CannotCheck(RuntimeError):
    """This installation has no ML-DSA, so it can say neither good nor bad."""


def required() -> bool:
    """Whether this process accepts hybrid signatures only."""
    v = os.getenv("XCP_PQ", "").strip().lower()
    if v not in ("", "prefer", "require"):
        raise SigningError(f"XCP_PQ must be prefer or require, not {v!r}")
    return v == "require"


def is_hybrid(who: str) -> bool:
    return bool(HYBRID.match(who.strip().lower()))


def address_of(who: str) -> str:
    """The secp256k1 half of a name: what a blockchain knows this person by."""
    return who.split("+", 1)[0]


def names(items: Iterable[str], where: str) -> frozenset[str]:
    """
    A list of who may sign. A typo must not silently trust nobody, and one person must
    not appear as two.
    """
    out: set[str] = set()
    for s in (x.strip().lower() for x in items):
        if not s:
            continue
        if not (ADDRESS.match(s) or HYBRID.match(s)):
            raise SigningError(f"{where}: {s!r} is not an address, nor an address{MARK}0x…")
        if required() and not is_hybrid(s):
            raise SigningError(f"{where}: {s} has no post-quantum key, and XCP_PQ=require. "
                               "See python -m protocol.signing")
        out.add(s)
    if len({address_of(s) for s in out}) != len(out):
        raise SigningError(f"{where} lists one address twice, with and without its "
                           "post-quantum key; keep the one with it")
    return frozenset(out)


# ── keys ───────────────────────────────────────────────────────────────────

def _split(key: str) -> tuple[str, Any]:
    """The secp256k1 secret, and the ML-DSA key or None."""
    classical, mark, seed = key.strip().partition(MARK)
    if not _SECRET.match(classical) or (mark and not _SECRET.match(seed)):
        raise SigningError("a key is 0x and 64 hexadecimal digits, and a hybrid one is that"
                           f"{MARK} and 64 more")
    if not mark:
        return classical, None
    try:
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    except ImportError:
        raise SigningError("hybrid keys need cryptography 48 or later") from None
    return classical, MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(seed.removeprefix("0x")))


def who_has(key: str) -> str:
    """The name of whoever holds this key."""
    from eth_account import Account
    classical, pq = _split(key)
    address = Account.from_key(classical).address
    if pq is None:
        return address
    return address.lower() + MARK + digest(pq.public_key().public_bytes_raw())


def generate(*, hybrid: bool = True) -> str:
    import secrets
    from eth_account import Account
    k = Account.create().key.hex()
    k = k if k.startswith("0x") else "0x" + k
    return k + MARK + "0x" + secrets.token_hex(32) if hybrid else k


def classical_part(key: str) -> str:
    """For what only secp256k1 can do: sending a transaction to a blockchain."""
    return _split(key)[0]


# ── signatures ─────────────────────────────────────────────────────────────

def _bytes(message: Any) -> bytes:
    """What an Ethereum signature hashes: EIP-712 or plain text (EIP-191)."""
    return b"\x19" + message.version + message.header + message.body


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def sign(message: Any, key: str) -> str:
    """Sign an eth_account message with whichever kind of key this is."""
    from eth_account import Account
    classical, pq = _split(key)
    sig = bytes(Account.sign_message(message, private_key=classical).signature)
    if pq is None:
        return "0x" + sig.hex()
    whole = sig + pq.public_key().public_bytes_raw() + pq.sign(_bytes(message), CONTEXT)
    return PREFIX + _b64(whole)


def signer(message: Any, signature: str, *, strict: Optional[bool] = None) -> str:
    """
    Who signed this, in lower case. Raises if the signature is malformed, if either half
    of a hybrid does not hold, or if it is not hybrid and has to be: `strict`, which is
    XCP_PQ=require unless the caller decides.
    """
    from eth_account import Account
    if not isinstance(signature, str) or len(signature) > MAX_TEXT:
        raise SigningError("not a signature")
    if not signature.startswith(PREFIX):
        if required() if strict is None else strict:
            raise SigningError("the signature is not post-quantum, and XCP_PQ=require")
        return Account.recover_message(message, signature=signature).lower()
    text = signature[len(PREFIX):]
    try:
        whole = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        whole = b""
    if _b64(whole) != text:                             # one spelling, in every language
        raise SigningError("the signature is not base64url")
    if len(whole) != CLASSICAL + PUBLIC + SIGNATURE:
        raise SigningError("the signature has the wrong length")
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
    except ImportError:
        raise CannotCheck("hybrid signatures need cryptography 48 or later") from None
    public = whole[CLASSICAL:CLASSICAL + PUBLIC]
    try:
        MLDSA65PublicKey.from_public_bytes(public).verify(
            whole[CLASSICAL + PUBLIC:], _bytes(message), CONTEXT)
    except InvalidSignature:
        raise SigningError("the post-quantum half of the signature is wrong") from None
    address = Account.recover_message(message, signature=whole[:CLASSICAL]).lower()
    return address + MARK + digest(public)


def main(argv: Optional[list[str]] = None) -> int:
    import argparse
    import sys
    ap = argparse.ArgumentParser(prog="python -m protocol.signing")
    ap.add_argument("cmd", choices=("keygen", "upgrade", "who"))
    a = ap.parse_args(argv)
    try:
        if a.cmd == "keygen":
            key = generate()
        else:
            key = os.getenv("XCP_KEY", "")
            if not key:
                raise SigningError("put the key in XCP_KEY")
            if a.cmd == "upgrade":
                if MARK in key:
                    raise SigningError("this key is already hybrid")
                import secrets
                _split(key)
                key += MARK + "0x" + secrets.token_hex(32)
        name = who_has(key)
    except SigningError as e:
        print(e, file=sys.stderr)
        return 1
    if a.cmd != "who":
        print("secret, keep it in your secret store:", file=sys.stderr)
        print(key)
        print("name, for the lists of who may sign:", file=sys.stderr)
        print(name, file=sys.stderr)
    else:
        print(name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
