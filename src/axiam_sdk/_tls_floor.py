"""TLS 1.3 minimum on the SDK's own TLS contexts (CONTRACT.md §6.3, contract 1.73).

* :func:`require_tls13` sets ``minimum_version = TLSv1_3`` on an ``ssl.SSLContext`` the SDK
  built itself (rules 1–2): per context, never on the ``ssl`` module, ``OPENSSL_CONF`` or a
  default context.
* :func:`enforces_tls13` tells whether a context already refuses TLS 1.2 and older. A caller's
  own context (``custom_ca=ssl.SSLContext(...)``) is never modified (§6.2 rule 3), so one that
  still allows TLS 1.2 is refused at construction instead of silently lowering the floor
  (rule 3: no API lowers it).

There is no opt-out. ``grpcio`` exposes no minimum-version setting; that transport is recorded in
the README as rule 4 requires.
"""

from __future__ import annotations

import ssl

# `MAXIMUM_SUPPORTED` as a minimum is the newest version the library knows: TLS 1.3 or later.
_TLS13_OR_LATER = frozenset({ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.MAXIMUM_SUPPORTED})


def require_tls13(context: ssl.SSLContext) -> ssl.SSLContext:
    """Make TLS 1.3 the minimum protocol version of an SDK-built ``context``; returns it."""
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context


def enforces_tls13(context: ssl.SSLContext) -> bool:
    """Whether ``context`` never offers TLS 1.2 or older (its minimum is TLS 1.3)."""
    return context.minimum_version in _TLS13_OR_LATER
