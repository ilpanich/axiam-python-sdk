"""Post-quantum key exchange on the SDK's own TLS connections (CONTRACT.md §6.2, contract 1.70).

Three things live here:

* :func:`prefer_hybrid_group` gives an ``ssl.SSLContext`` **the SDK built itself** the group
  order of rules 1 and 7, ``X25519MLKEM768`` first, where the runtime can be told to. It is
  never applied to a caller's context (rule 3) and never removes X25519 or P-256.
* :func:`offers_hybrid_first` answers "will this context offer ``X25519MLKEM768`` first?" by
  asking the context itself: it has OpenSSL write a ClientHello into a memory BIO, never to a
  socket, and reads the ``supported_groups`` extension back (rule 4: derived from the stack in
  use, no network I/O). It does not modify the context.
* :func:`grpc_offers_hybrid` answers the same question for ``grpcio``, whose bundled BoringSSL
  has no group setting exposed to Python, from the installed ``grpcio`` itself.

Nothing in this module touches process-global TLS state: no ``OPENSSL_CONF``, no default
context, no ``ssl`` module attribute.
"""

from __future__ import annotations

import functools
import ssl
import struct
from dataclasses import dataclass
from typing import Any

#: The hybrid group's name, as CONTRACT.md §6.2 and OpenSSL spell it.
HYBRID_GROUP = "X25519MLKEM768"

# IANA TLS NamedGroup code point of X25519MLKEM768.
_HYBRID_CODEPOINT = 0x11EC

# The list an SDK-built context is given, in CONTRACT.md §6.2 rule 7's order: the hybrid group
# first, the two NIST-curve hybrids, then the classical groups (the rest of OpenSSL's default list
# after P-384, so that no peer it reaches by default is lost). No pure ML-KEM group. `*` asks for a
# key share (the hybrid one, plus X25519 so a classical-only server answers without a
# HelloRetryRequest, rule 1; none for the further hybrids); `?` lets OpenSSL skip a name it does
# not know rather than refuse the whole list.
_PREFERRED_GROUPS = (
    "?*X25519MLKEM768:?SecP256r1MLKEM768:?SecP384r1MLKEM1024:"
    "?*X25519:?secp256r1:?secp384r1:?x448:?secp521r1:?ffdhe2048:?ffdhe3072"
)

# grpcio releases from which the bundled BoringSSL offers X25519MLKEM768 first, with an X25519
# key share beside it. Measured against every minor release in the SDK's supported range: 1.78
# to 1.82 offer secp256r1 alone; 1.83 onward offer X25519MLKEM768, x25519, secp256r1,
# secp384r1, secp521r1.
_GRPC_HYBRID_FLOOR = (1, 83)

# A placeholder SNI for the in-memory ClientHello. Nothing resolves or connects to it.
_PROBE_SERVER_NAME = "pq-probe.invalid"


@dataclass(frozen=True)
class PostQuantumKexAvailability:
    """Whether each TLS transport this SDK ships will offer ``X25519MLKEM768`` first.

    Returned by ``AxiamClient.post_quantum_kex_available()`` (CONTRACT.md §6.2 rule 4). Each
    field is derived from the TLS stack actually in use in this runtime, as configured; an
    answer the SDK cannot establish is ``False``. ``False`` never means a connection fails: the
    handshake proceeds with classical key exchange.
    """

    #: The REST transport (httpx over the standard library's ``ssl``/OpenSSL), for this client.
    rest: bool
    #: The gRPC transport (``grpcio`` and its bundled BoringSSL).
    grpc: bool
    #: The AMQP transport the SDK dials itself: the §22 reactor dialer (aio-pika over ``ssl``).
    amqp: bool


def offers_hybrid_first(context: ssl.SSLContext) -> bool:
    """Whether ``context`` offers ``X25519MLKEM768`` as its first key-exchange group.

    Generates a ClientHello into a memory BIO and parses its ``supported_groups`` extension. No
    socket is opened and ``context`` is not modified. ``False`` when the hybrid group is absent,
    not first, or the answer cannot be established (rule 4).
    """
    try:
        groups = _client_hello_groups(context)
    except Exception:  # noqa: BLE001 - any failure to establish the answer is `False` (rule 4)
        return False
    return bool(groups) and groups[0] == _HYBRID_CODEPOINT


def prefer_hybrid_group(context: ssl.SSLContext) -> ssl.SSLContext:
    """Give an SDK-built ``context`` the §6.2 group order, where the runtime can be told to.

    Only for contexts the SDK created itself (rule 3). On a Python that exposes
    ``SSLContext.set_groups`` (3.15+) and a library that knows ``X25519MLKEM768``, the context is
    given that group first, then ``SecP256r1MLKEM768``, ``SecP384r1MLKEM1024`` and the classical
    groups (rules 1 and 7). Anywhere else nothing changes: OpenSSL 3.5 and later already offer
    ``X25519MLKEM768`` first, without the two further groups, and an older library offers
    classical ones only (rule 2: never required). Returns ``context`` for chaining.
    """
    set_groups = getattr(context, "set_groups", None)
    get_groups = getattr(context, "get_groups", None)
    if set_groups is None or get_groups is None:
        return context
    try:
        if HYBRID_GROUP not in get_groups():
            return context
        set_groups(_PREFERRED_GROUPS)
    except (ssl.SSLError, ValueError):
        pass  # the library refused the list: keep its defaults
    return context


def negotiated_group(ssl_object: Any) -> str | None:
    """The key-exchange group a TLS connection negotiated, or ``None`` if the stack cannot say.

    ``ssl_object`` is an ``ssl.SSLObject`` or ``ssl.SSLSocket``. The name is OpenSSL's, which is
    the ``NamedGroup`` name (``"X25519MLKEM768"``, ``"x25519"``, ``"secp256r1"``). Python exposes
    it from 3.15 (``SSLObject.group()``); earlier interpreters have no accessor and get ``None``.
    """
    group = getattr(ssl_object, "group", None)
    if group is None:
        return None
    try:
        name = group()
    except Exception:  # noqa: BLE001 - a diagnostic accessor must never fail a request
        return None
    return name if isinstance(name, str) and name else None


@functools.lru_cache(maxsize=1)
def grpc_offers_hybrid() -> bool:
    """Whether the installed ``grpcio`` offers ``X25519MLKEM768`` first on the channels it opens.

    ``grpcio`` exposes no key-exchange setting, so the SDK cannot configure it: the answer is
    the installed library's. ``True`` only for a ``grpcio`` at or above the release whose bundled
    BoringSSL offers the group first, and only when its extension module carries BoringSSL (a
    source build linked against a system OpenSSL is not something the SDK can vouch for, so it
    reports ``False``). Reads the local extension file; no network I/O. Cached per process.
    """
    try:
        import grpc
        from grpc._cython import cygrpc
    except Exception:  # noqa: BLE001 - grpcio absent or unimportable: cannot establish it
        return False
    if _version_tuple(getattr(grpc, "__version__", "")) < _GRPC_HYBRID_FLOOR:
        return False
    path = getattr(cygrpc, "__file__", None)
    if not path:
        return False
    try:
        with open(path, "rb") as handle:
            return _file_contains(handle, b"BoringSSL")
    except OSError:
        return False


def _version_tuple(version: str) -> tuple[int, int]:
    """``"1.85.4"`` -> ``(1, 85)``; anything unparseable -> ``(0, 0)``."""
    parts = version.split(".")
    try:
        return int(parts[0]), int("".join(ch for ch in parts[1] if ch.isdigit()) or "0")
    except (IndexError, ValueError):
        return (0, 0)


def _file_contains(handle: Any, needle: bytes, chunk_size: int = 1 << 20) -> bool:
    """Stream ``handle`` looking for ``needle`` without holding the whole file in memory."""
    tail = b""
    while True:
        chunk = handle.read(chunk_size)
        if not chunk:
            return False
        if needle in tail + chunk:
            return True
        tail = chunk[-(len(needle) - 1) :]


def _client_hello_groups(context: ssl.SSLContext) -> list[int]:
    """The ``supported_groups`` list, in order, of the ClientHello ``context`` would send."""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(
        incoming, outgoing, server_side=False, server_hostname=_PROBE_SERVER_NAME
    )
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass  # expected: the ClientHello is written and OpenSSL now waits for a ServerHello
    return _parse_supported_groups(outgoing.read())


def _parse_supported_groups(records: bytes) -> list[int]:
    """Parse TLS records holding a ClientHello and return its ``supported_groups`` code points.

    Raises ``ValueError`` on anything that is not a well-formed ClientHello.
    """
    handshake = b""
    offset = 0
    while offset + 5 <= len(records):
        content_type = records[offset]
        (length,) = struct.unpack(">H", records[offset + 3 : offset + 5])
        if content_type != 0x16:
            raise ValueError("not a handshake record")
        handshake += records[offset + 5 : offset + 5 + length]
        offset += 5 + length
    if len(handshake) < 4 or handshake[0] != 0x01:
        raise ValueError("not a ClientHello")
    body = handshake[4 : 4 + int.from_bytes(handshake[1:4], "big")]
    pos = 2 + 32  # legacy_version, random
    pos += 1 + body[pos]  # legacy_session_id
    pos += 2 + int.from_bytes(body[pos : pos + 2], "big")  # cipher_suites
    pos += 1 + body[pos]  # legacy_compression_methods
    end = pos + 2 + int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    if end > len(body):
        raise ValueError("truncated ClientHello")
    while pos + 4 <= end:
        ext_type, ext_len = struct.unpack(">HH", body[pos : pos + 4])
        data = body[pos + 4 : pos + 4 + ext_len]
        pos += 4 + ext_len
        if ext_type == 0x000A:  # supported_groups
            list_len = int.from_bytes(data[:2], "big")
            groups = data[2 : 2 + list_len]
            return [int.from_bytes(groups[i : i + 2], "big") for i in range(0, len(groups) - 1, 2)]
    return []
