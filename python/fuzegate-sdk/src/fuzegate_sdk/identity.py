"""Workload identity hygiene.

The agent holds one kind of credential: a short-lived workload token whose audience is the broker.
The SDK looks at the token's *unverified* header and claims only to refuse, before any network
access, anything else it might be handed by mistake: a human or operator token, a service token, a
long-lived token or a downstream credential. It does not verify signatures and grants nothing; the
broker verifies every token strictly (pinned issuer and keys, ES256, audience, expiry, registry,
revocation). No part of a token ever appears in an error, a log record or a ``repr``.
"""

from __future__ import annotations

import base64
import binascii
import json
import time
from collections.abc import Callable
from typing import Any

from fuzegate_sdk import contract as c
from fuzegate_sdk.errors import CredentialRejected

#: Clock skew tolerated in the local expiry check (the broker applies its own, 30 s).
CLOCK_SKEW_SECONDS = 30

TokenSource = Callable[[], str]


def _segment(part: str) -> dict[str, Any]:
    try:
        raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
        value = json.loads(raw.decode("utf-8"))
    except (binascii.Error, UnicodeDecodeError, ValueError) as e:
        raise CredentialRejected("TOKEN_MALFORMED") from e
    if not isinstance(value, dict):
        raise CredentialRejected("TOKEN_MALFORMED")
    return value


def check_workload_token(token: str, now: float | None = None) -> None:
    """Raises :class:`CredentialRejected` unless ``token`` looks like a current broker token."""
    if not isinstance(token, str) or not token or any(ch.isspace() for ch in token):
        raise CredentialRejected("TOKEN_MALFORMED")
    parts = token.split(".")
    if len(parts) != 3 or not all(parts):
        raise CredentialRejected("TOKEN_MALFORMED")
    header, claims = _segment(parts[0]), _segment(parts[1])
    if header.get("typ") != c.WORKLOAD_TOKEN_TYPE:
        raise CredentialRejected("NOT_A_WORKLOAD_TOKEN")
    audience = claims.get("aud")
    if audience != c.BROKER_AUDIENCE and audience != [c.BROKER_AUDIENCE]:
        raise CredentialRejected("NOT_FOR_THE_BROKER")
    issued, expires = claims.get("iat"), claims.get("exp")
    if not isinstance(issued, int) or not isinstance(expires, int):
        raise CredentialRejected("TOKEN_MALFORMED")
    if expires - issued > c.WORKLOAD_MAX_LIFETIME_SECONDS:
        raise CredentialRejected("TOKEN_LIFETIME_TOO_LONG")
    current = time.time() if now is None else now
    if expires <= current - CLOCK_SKEW_SECONDS:
        raise CredentialRejected("TOKEN_EXPIRED")


def token_source(token: str | TokenSource) -> TokenSource:
    """A callable returning the current token (called once per request, so tokens can rotate)."""
    if callable(token):
        return token
    fixed = token

    def source() -> str:
        return fixed

    return source
