"""Time-based one-time codes (RFC 6238), as used by authenticator apps.

Works with Google Authenticator, Microsoft Authenticator, Authy, 2FAS,
Aegis and others: six digits that change every 30 seconds.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
import urllib.parse

PERIOD = 30
DIGITS = 6


def new_secret() -> str:
    """A random 160-bit key in the base32 form authenticator apps expect."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _key(secret: str) -> bytes:
    clean = secret.replace(" ", "").upper()
    return base64.b32decode(clean + "=" * (-len(clean) % 8))


def code_at(secret: str, step: int) -> str:
    digest = hmac.new(_key(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10 ** DIGITS).zfill(DIGITS)


def current_step(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // PERIOD)


def verify(secret: str, code: str, *, last_step: int = 0, now: float | None = None, window: int = 1) -> int | None:
    """The time step the code belongs to, or None.

    Accepts one step either side for clock drift, and never a step at or
    before ``last_step``, so a code seen over someone's shoulder cannot be
    used a second time.
    """
    clean = "".join(ch for ch in str(code) if ch.isdigit())
    if len(clean) != DIGITS or not secret:
        return None
    step = current_step(now)
    for candidate in range(step - window, step + window + 1):
        if candidate <= last_step:
            continue
        if hmac.compare_digest(code_at(secret, candidate), clean):
            return candidate
    return None


def provisioning_uri(secret: str, account: str, issuer: str = "TripWire Fleet") -> str:
    label = urllib.parse.quote(f"{issuer}:{account}")
    query = urllib.parse.urlencode({"secret": secret, "issuer": issuer, "algorithm": "SHA1",
                                    "digits": DIGITS, "period": PERIOD})
    return f"otpauth://totp/{label}?{query}"


def group_secret(secret: str) -> str:
    """The key in groups of four, easier to type by hand."""
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))


def new_recovery_codes(count: int = 10) -> list[str]:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    codes = []
    for _ in range(count):
        raw = "".join(secrets.choice(alphabet) for _ in range(10))
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes
