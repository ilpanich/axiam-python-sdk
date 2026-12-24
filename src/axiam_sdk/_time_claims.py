"""The one range check for signed time claims (CONTRACT.md contract 1.75 draft).

``exp``, ``nbf`` and ``iat`` are finite JSON numbers from 0 to the last second of the year 9999;
a fraction is a number (RFC 7519 ``NumericDate``). Where whole seconds are needed the rounding
never lets a token live longer: ``exp`` down, ``nbf`` and ``iat`` up. Every verifying path
(access, ID, logout token, SET, DPoP proof) applies the range check to the raw payload before any
other time check, so that a huge or non-finite value is the path's own typed refusal rather than
an ``OverflowError`` or a comparison that quietly passes.
"""

from __future__ import annotations

import math
import time
from collections.abc import Mapping
from typing import Any, TypeGuard

import jwt

#: 9999-12-31T23:59:59Z.
MAX_TIME_CLAIM = 253_402_300_799


def is_numeric_date(value: object) -> TypeGuard[int | float]:
    """Whether ``value`` is a JSON number that is finite and in range."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return False
    return 0 <= value <= MAX_TIME_CLAIM  # false for NaN and both infinities


def invalid_time_claim(claims: Mapping[str, Any]) -> str | None:
    """The name of the first ``exp``/``nbf``/``iat`` that is present and not a numeric date."""
    for name in ("exp", "nbf", "iat"):
        if name in claims and not is_numeric_date(claims[name]):
            return name
    return None


def unverified_invalid_time_claim(token: str) -> str | None:
    """:func:`invalid_time_claim` of a JWT's payload, read **without** verifying anything.

    Only ever a reason to refuse: it runs before the verifying decode, whose own time arithmetic
    would overflow. An unreadable token answers ``None`` and is left to that decode.
    """
    try:
        claims = jwt.decode(token, options={"verify_signature": False})
    except (jwt.PyJWTError, ValueError, TypeError, OverflowError):
        return None
    return invalid_time_claim(claims)


def starts_in_the_future(claims: Mapping[str, Any], leeway: float) -> str | None:
    """``"nbf"`` or ``"iat"`` when that claim, rounded up to whole seconds, is later than now plus
    ``leeway``. PyJWT truncates both, which would admit a fractional one up to a second early."""
    limit = time.time() + leeway
    for name in ("nbf", "iat"):
        value = claims.get(name)
        if value is not None and math.ceil(value) > limit:
            return name
    return None
