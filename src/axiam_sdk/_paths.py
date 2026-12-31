"""A caller's string as one segment of a request path."""

from __future__ import annotations

from urllib.parse import quote

from axiam_sdk._errors import NetworkError


def path_segment(value: str, parameter: str, operation: str) -> str:
    """``value`` as exactly one path segment: percent-encoded, ``/``, ``?`` and ``#``
    included. ``""``, ``"."`` and ``".."`` are refused before any wire call, because a URL
    path drops or climbs them and the request would reach another route.

    Raises:
        NetworkError: client-side, for one of those three values.
    """
    if value in ("", ".", ".."):
        raise NetworkError(f"{operation}: {parameter} cannot be {value!r} in a path")
    return quote(value, safe="")
