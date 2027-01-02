"""CONTRACT.md §6 — ``https`` only, with the loopback exception and no opt-out."""

from __future__ import annotations

import ipaddress

import httpx

#: The URL schemes gRPC resolves itself; their targets are opened with TLS like ``host:port``.
_GRPC_RESOLVERS = ("dns:", "unix:", "unix-abstract:", "ipv4:", "ipv6:", "vsock:")


def _is_loopback(host: str) -> bool:
    """Exactly ``localhost``, an address in ``127.0.0.0/8``, or ``::1``."""
    if host.lower() in ("localhost", "::1"):
        return True
    try:
        return ipaddress.IPv4Address(host).is_loopback
    except ValueError:
        return False


def is_allowed_url(url: str) -> bool:
    """Whether a request may go to ``url``: ``https``, or ``http`` on a loopback host.

    The host is read as the transport's URL parser reads it, so user information never counts.
    A value that does not parse, or has no host, is refused.
    """
    try:
        parsed = httpx.URL(url)
        host = parsed.raw_host.decode("ascii")
    except (httpx.InvalidURL, TypeError, UnicodeError):
        return False
    if not host:
        return False
    return parsed.scheme == "https" or (parsed.scheme == "http" and _is_loopback(host))


def require_https(url: str, option: str) -> str:
    """``url`` if a request may go to it; otherwise a configuration error naming ``option``.

    Raises:
        ValueError: the value is refused. It is not echoed: a URL can hold a password.
    """
    if not is_allowed_url(url):
        raise ValueError(
            f"{option} must be an https URL (http only for localhost, 127.0.0.0/8 or [::1]; "
            "CONTRACT.md §6)"
        )
    return url


def grpc_target(target: str) -> str:
    """The ``host:port`` to open, with TLS, for a gRPC ``target``.

    A URL is held to :func:`require_https` and reduced to its authority; a gRPC resolver
    target or a scheme-less ``host:port`` is kept.

    Raises:
        ValueError: the target is refused.
    """
    if target.lower().startswith(_GRPC_RESOLVERS):
        return target
    if "://" not in target:
        if not target or target.startswith("/"):
            raise ValueError("the gRPC target must name a host")
        return target
    require_https(target, "the gRPC target")
    return httpx.URL(target).netloc.decode("ascii")
