"""OPAQUE (RFC 9807) — the protocol half, bound over the shared C ABI.

This module contains **no cryptography**. Its predecessor, ``_srp.py``, was 441
lines of modular exponentiation, ``PAD()`` and transcript hashing, because SRP
is arithmetic every language can express and so every AXIAM client wrote its
own. OPAQUE is not — it needs an oblivious PRF, ``hash_to_curve``,
``expand_message_xmd``, an envelope construction and a three-message AKE — so
``CONTRACT.md`` §23.1 forbids an SDK from implementing it. What is here is a
``ctypes`` binding to ``libaxiam_opaque_ffi``, the same implementation the
AXIAM server links and every other SDK binds.

Loading
-------

The shared library is **optional**, exactly as ``argon2-cffi`` was for SRP: a
consumer whose tenant does not use OPAQUE should not be made to install a
compiled artifact. It is not a PyPI package — there is no ``[opaque]`` extra to
install, because the artifact is a Rust ``cdylib`` published as a GitHub release
asset of ``ilpanich/axiam``, one per platform. Set ``AXIAM_OPAQUE_LIBRARY``
to its absolute path (on Linux the loader path also works; macOS and Windows
have no default, see :func:`_candidate_names`). When it is absent
:func:`opaque_available` returns ``False`` and the login path raises
:class:`NetworkError` saying exactly that, rather than throwing something that
looks like a wrong password.

Ownership
---------

Every non-NULL ``char *`` the library returns is Rust-allocated and must be
released with ``axiam_opaque_string_free``; every state handle is single-use
and is consumed by its ``finish``. Both rules are enforced here rather than
being left to callers — :func:`_take` frees on the way out, and the exchange
classes null their handle once spent, so a double-finish raises a Python error
instead of passing a dangling pointer across the ABI.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import sys
import threading
from dataclasses import dataclass
from typing import Any

from ._errors import AuthError, NetworkError

#: Cost bands, matching ``axiam_opaque::AxiamKsf`` (§23.4 rule 4).
#:
#: A server is trusted to name its own policy, not to name a cost that would
#: wedge every device an account owns. The library range-checks too; doing it
#: here as well means the refusal carries a Python-side message naming the
#: field, which a caller can act on.
_BOUNDS: dict[str, tuple[int, int]] = {
    "memory_kib": (8192, 1_048_576),
    "iterations": (1, 10),
    "parallelism": (1, 16),
    "log_n": (14, 20),
    "r": (1, 16),
    "p": (1, 16),
}

_LIB_ENV = "AXIAM_OPAQUE_LIBRARY"

# ``sys.platform`` values whose dynamic loading is Windows': no bare-name default.
_WINDOWS_LIKE = ("win32", "cygwin", "msys")

_lock = threading.Lock()
_lib: ctypes.CDLL | None = None
_load_attempted = False


def _is_absolute(path: str, platform: str) -> bool:
    """Whether *path* is absolute on *platform*, judged without touching the host.

    On Windows only a drive-qualified path (``C:\\…``, ``C:/…``) or a UNC path
    (``\\\\server\\share\\…``) counts: ``\\x.dll`` is relative to the current
    drive and ``C:x.dll`` to that drive's current directory. Cygwin and MSYS
    run on the Windows loader, so they take the same rules, and additionally
    accept a POSIX-absolute ``/…`` path (the emulation layer maps it to a drive).
    """
    if platform in _WINDOWS_LIKE:
        windows_absolute = (
            len(path) >= 3 and path[0].isalpha() and path[1] == ":" and path[2] in "\\/"
        ) or path[:2] in ("\\\\", "//")
        if platform == "win32":
            return windows_absolute
        return windows_absolute or path.startswith("/")
    return path.startswith("/")


def _ld_library_path_is_safe(value: str | None) -> bool:
    """Whether every element of an ``LD_LIBRARY_PATH`` value is absolute.

    An empty element (``a::b``, a leading or trailing ``:``) is read by the
    ELF loader as the working directory, and a relative one is resolved
    against it; either lets a planted file satisfy a bare-name ``dlopen``.
    Unset or empty means no elements at all, which is safe.
    """
    if not value:
        return True
    return all(element.startswith("/") for element in value.split(":"))


def _candidate_names() -> list[str]:
    """The exact strings :func:`_load` may hand to ``ctypes.CDLL``, in order.

    SB-31 (audit lead N26). ``AXIAM_OPAQUE_LIBRARY`` wins when set — the normal
    case for a container image that ships the artifact alongside the
    application — but only as an absolute path: a relative one resolves against
    the working directory, and is refused.

    Without it, Linux keeps the bare ``libaxiam_opaque_ffi.so``: glibc's search
    does not include the working directory, unless ``LD_LIBRARY_PATH`` (read
    here, at resolution time) has an empty or relative element, in which case
    the bare name is refused (a relative ``DT_RUNPATH`` of the host executable
    is the deployer's to avoid). macOS, Windows, Cygwin and MSYS get no default at
    all. A bare leaf name there is resolved by the platform loader's own search,
    which on macOS (dyld) may consult the working directory, and this package's
    own directory is owned by pip, where no installer puts a native library. An
    empty list leaves OPAQUE unavailable with a message naming the variable.
    """
    platform = sys.platform
    override = os.environ.get(_LIB_ENV)
    if override:
        return [override] if _is_absolute(override, platform) else []
    if platform == "darwin" or platform in _WINDOWS_LIKE:
        return []
    if not _ld_library_path_is_safe(os.environ.get("LD_LIBRARY_PATH")):
        return []
    return ["libaxiam_opaque_ffi.so"]


def _declare(lib: ctypes.CDLL) -> None:
    """Pin every signature.

    Not optional hygiene: without ``restype`` ctypes assumes ``int``, which
    truncates a 64-bit pointer to 32 bits on most platforms and produces a
    segfault at a place unrelated to the mistake.
    """
    c_char_p = ctypes.c_char_p
    c_void_p = ctypes.c_void_p

    lib.axiam_opaque_string_free.argtypes = [c_void_p]
    lib.axiam_opaque_string_free.restype = None

    lib.axiam_opaque_last_error.argtypes = []
    lib.axiam_opaque_last_error.restype = c_char_p

    lib.axiam_opaque_available.argtypes = []
    lib.axiam_opaque_available.restype = ctypes.c_int32

    lib.axiam_opaque_ksf_argon2id.argtypes = [ctypes.c_uint32] * 3
    lib.axiam_opaque_ksf_argon2id.restype = c_void_p

    lib.axiam_opaque_ksf_scrypt.argtypes = [ctypes.c_uint8, ctypes.c_uint32, ctypes.c_uint32]
    lib.axiam_opaque_ksf_scrypt.restype = c_void_p

    lib.axiam_opaque_ksf_free.argtypes = [c_void_p]
    lib.axiam_opaque_ksf_free.restype = None

    lib.axiam_opaque_registration_start.argtypes = [c_char_p, ctypes.POINTER(c_void_p)]
    lib.axiam_opaque_registration_start.restype = c_void_p

    lib.axiam_opaque_registration_finish.argtypes = [
        c_void_p,
        c_char_p,
        c_char_p,
        c_void_p,
        ctypes.POINTER(c_void_p),
    ]
    lib.axiam_opaque_registration_finish.restype = c_void_p

    lib.axiam_opaque_registration_free.argtypes = [c_void_p]
    lib.axiam_opaque_registration_free.restype = None

    lib.axiam_opaque_login_start.argtypes = [c_char_p, ctypes.POINTER(c_void_p)]
    lib.axiam_opaque_login_start.restype = c_void_p

    lib.axiam_opaque_login_finish.argtypes = [
        c_void_p,
        c_char_p,
        c_char_p,
        c_void_p,
        ctypes.POINTER(c_void_p),
        ctypes.POINTER(c_void_p),
    ]
    lib.axiam_opaque_login_finish.restype = c_void_p

    lib.axiam_opaque_login_free.argtypes = [c_void_p]
    lib.axiam_opaque_login_free.restype = None


def _load() -> ctypes.CDLL | None:
    """Load the library once per process, memoizing failure as well as success.

    Memoizing the failure matters: retrying ``dlopen`` on every login would be a
    per-request filesystem walk for a file that is not going to appear.
    """
    global _lib, _load_attempted
    with _lock:
        if _load_attempted:
            return _lib
        _load_attempted = True
        for name in _candidate_names():
            try:
                lib = ctypes.CDLL(name)
            except OSError:
                continue
            try:
                _declare(lib)
            except AttributeError:
                # The file loaded but is not this library — a name collision on
                # the search path. Treat it as absent rather than calling into
                # whatever it actually is.
                continue
            _lib = lib
            return _lib
        return None


def _reset_for_tests() -> None:
    """Forget the memoized load. Test-only."""
    global _lib, _load_attempted
    with _lock:
        _lib = None
        _load_attempted = False


def _set_for_tests(lib: Any) -> None:
    """Inject a library, bypassing the loader. Test-only."""
    global _lib, _load_attempted
    with _lock:
        _lib = lib
        _load_attempted = True


def opaque_available() -> bool:
    """Whether this installation can perform OPAQUE (§23.2).

    Reports rather than raising, so an application can choose the password path
    before attempting a login instead of discovering the gap mid-exchange.
    """
    lib = _load()
    return lib is not None and bool(lib.axiam_opaque_available())


def _require() -> ctypes.CDLL:
    """The library, or a refusal that names the artifact rather than the user.

    Absent is a deployment fact, so it must never surface as anything a caller
    could mistake for a wrong password.
    """
    lib = _load()
    if lib is None:
        raise NetworkError(
            "OPAQUE is not available: the shared library "
            "`libaxiam_opaque_ffi` could not be loaded. Download the asset for "
            "your platform from the axiam release page, then set "
            "AXIAM_OPAQUE_LIBRARY to its absolute path (required on macOS and "
            "Windows; on Linux the loader path also works unless LD_LIBRARY_PATH "
            "has an empty or relative element, which is refused: fix it or set "
            "AXIAM_OPAQUE_LIBRARY)."
        )
    return lib


def _last_error(lib: ctypes.CDLL, fallback: str) -> str:
    """The library's description of the last failure, or *fallback*.

    A NULL return with nothing behind it is a library bug, but a caller still
    deserves a sentence rather than an empty one.
    """
    raw = lib.axiam_opaque_last_error()
    if not raw:
        return fallback
    text: str = raw.decode("utf-8", "replace")
    return text


def _take(lib: ctypes.CDLL, ptr: Any) -> str:
    """Take ownership of a returned string, freeing the Rust allocation."""
    if not ptr:
        raise NetworkError(f"OPAQUE: {_last_error(lib, 'the library returned no value')}")
    try:
        return ctypes.cast(ptr, ctypes.c_char_p).value.decode("utf-8")  # type: ignore[union-attr]
    finally:
        lib.axiam_opaque_string_free(ptr)


def _password_bytes(password: str) -> bytes:
    """The password as the C ABI takes it: NUL-terminated, so one with a NUL
    inside is refused rather than cut there. The error never echoes it."""
    if "\0" in password:
        raise NetworkError("OPAQUE: the password contains a NUL character, which is not supported")
    return password.encode("utf-8")


@dataclass(frozen=True)
class KsfParams:
    """The key-stretching fields a ``*/start`` response carries.

    Flat and optional, matching the wire format: fields that do not apply to
    the named function are **absent, not zero**. Reading a missing
    ``memory_kib`` as ``0`` would stretch with the wrong cost and fail against
    a record that is perfectly good (§23.4 rule 5).
    """

    ksf: str
    memory_kib: int | None = None
    iterations: int | None = None
    parallelism: int | None = None
    log_n: int | None = None
    r: int | None = None
    p: int | None = None

    @classmethod
    def from_wire(cls, wire: dict[str, Any]) -> KsfParams:
        """Read the flat fields, preserving absence."""

        def opt(name: str) -> int | None:
            """Absent stays absent; present is coerced (JSON may carry it as a
            string)."""
            value = wire.get(name)
            return None if value is None else int(value)

        return cls(
            ksf=str(wire.get("ksf", "")),
            memory_kib=opt("memory_kib"),
            iterations=opt("iterations"),
            parallelism=opt("parallelism"),
            log_n=opt("log_n"),
            r=opt("r"),
            p=opt("p"),
        )

    def _require(self, name: str, value: int | None) -> int:
        """One cost the named function needs, present and within its band."""
        if value is None:
            raise NetworkError(f"OPAQUE: the server named ksf `{self.ksf}` without `{name}`")
        low, high = _BOUNDS[name]
        if not low <= value <= high:
            raise NetworkError(
                f"OPAQUE: the server named {name}={value} for `{self.ksf}`, "
                f"outside the accepted {low}..{high}"
            )
        return value

    def _build(self, lib: ctypes.CDLL) -> Any:
        """Build the library's KSF handle from what the **server** named.

        Never from local defaults, and never cached across exchanges: a
        credential enrolled under one cost keeps working after a tenant raises
        its policy, so a client that guessed would derive a different randomized
        password and fail against a good record (§23.4 rule 2).

        An unrecognised function is refused, never substituted — substituting
        produces a well-formed randomized password no AXIAM server agrees with,
        surfacing to the user as a wrong password (§23.4 rule 3).
        """
        if self.ksf == "argon2id":
            handle = lib.axiam_opaque_ksf_argon2id(
                self._require("memory_kib", self.memory_kib),
                self._require("iterations", self.iterations),
                self._require("parallelism", self.parallelism),
            )
        elif self.ksf == "scrypt":
            handle = lib.axiam_opaque_ksf_scrypt(
                self._require("log_n", self.log_n),
                self._require("r", self.r),
                self._require("p", self.p),
            )
        else:
            raise NetworkError(
                "OPAQUE: this SDK cannot perform the key-stretching function "
                f"the server named (`{self.ksf}`)"
            )
        if not handle:
            raise NetworkError(f"OPAQUE: {_last_error(lib, 'invalid KSF parameters')}")
        return handle


#: The one ``mode`` value that permits a password-login retry (§23.4 rule 7).
#:
#: Compared against rather than enumerated: an unrecognised value — including a
#: ``mode`` a server newer than this SDK invents — must behave as ``required``,
#: because failing closed there costs a user one refused login and failing open
#: would put a plaintext password on the wire the contract says must stay here.
OPAQUE_MODE_OPTIONAL = "optional"


@dataclass(frozen=True)
class OpaqueLoginStart:
    """The ``POST /api/v1/auth/opaque/login/start`` response, as this SDK reads
    it (§23.5).

    Only four things in that body matter to a client: the sealed
    ``opaque_session`` to echo back, the ``ke2`` to open, the key-stretching
    parameters to open it with, and ``mode``. Reading them into one frozen
    object rather than passing the raw ``dict`` around is what lets the sync and
    async clients share the decision in :attr:`allows_password_fallback`
    instead of each spelling it out.
    """

    opaque_session: str
    ke2: str | None
    ksf: KsfParams
    mode: str | None

    @classmethod
    def from_wire(cls, wire: dict[str, Any]) -> OpaqueLoginStart:
        """Read the response body, tolerating an absent ``mode``.

        ``mode`` arrived with contract 1.29, so a server that predates it sends
        nothing — which :attr:`allows_password_fallback` treats as ``required``.
        ``ke2`` is read as optional here so that a response missing it becomes
        the caller's "malformed response" :class:`NetworkError` rather than a
        ``KeyError`` raised from a parser.
        """
        mode = wire.get("mode")
        return cls(
            opaque_session=str(wire.get("opaque_session", "")),
            ke2=None if wire.get("ke2") is None else str(wire["ke2"]),
            ksf=KsfParams.from_wire(wire),
            mode=None if mode is None else str(mode),
        )

    @property
    def allows_password_fallback(self) -> bool:
        """Whether a failed ``KE2`` may be retried over ``POST /auth/login``
        (§23.4 rule 7).

        True for exactly one value, ``"optional"``. Under that mode an account
        with no registration record is the ordinary case rather than an error:
        every account has none the moment an operator enables OPAQUE, and they
        acquire one only as they next set a password, so a client that treated
        the failed exchange as final would lock out every user of a tenant
        mid-migration — the state ``optional`` exists to serve.

        False for ``"required"``, for an unrecognised value, and for a response
        carrying no ``mode`` at all (a server older than the field). Under
        ``required`` the retry would be refused anyway — ``/auth/login`` answers
        ``403 opaque_required`` for every principal in the tenant — so trying
        would put a plaintext password on the wire for nothing.

        This field is **not** downgrade protection and must not be presented as
        such: a hostile server that wanted the plaintext could answer ``404``
        and get the fallback whatever it puts here. ``required`` is what closes
        that, server-side, by refusing ``/auth/login`` before examining any
        credential.
        """
        return self.mode == OPAQUE_MODE_OPTIONAL


class _Exchange:
    """Shared handle bookkeeping for the two exchanges.

    The handle is single-use: the library consumes it in ``finish`` whether that
    succeeds or fails. Nulling it here means a second call raises a Python error
    rather than handing a dangling pointer across the ABI, and ``__del__``
    releases an exchange the caller abandoned.
    """

    _free_name = ""

    def __init__(self, lib: ctypes.CDLL, handle: Any, first_message: str) -> None:
        """Adopt *handle*, which this object now owns and must release exactly
        once."""
        self._lib = lib
        self._handle: Any = handle
        self._first = first_message

    def _consume(self) -> Any:
        """Spend the handle, or refuse if it is already spent."""
        if not self._handle:
            raise NetworkError("OPAQUE: this exchange has already been completed")
        handle, self._handle = self._handle, None
        return handle

    def __del__(self) -> None:  # pragma: no cover - depends on GC timing
        """Release an exchange the caller abandoned — a login started and never
        finished still holds Rust-side state."""
        handle, self._handle = getattr(self, "_handle", None), None
        if handle:
            getattr(self._lib, self._free_name)(handle)


class RegistrationExchange(_Exchange):
    """One in-flight enrolment."""

    _free_name = "axiam_opaque_registration_free"

    @property
    def request(self) -> str:
        """Hex ``RegistrationRequest``, for ``register/start``."""
        return self._first

    def finish(self, password: str, registration_response: str, ksf: KsfParams) -> str:
        """Seal the envelope, returning the hex ``RegistrationRecord``."""
        # The key-stretching handle is built BEFORE the state is spent, and the
        # order is load-bearing. ``_build`` refuses an unrecognised function or
        # an out-of-range cost, and if the state had already been taken out of
        # its slot by then it could never be freed -- a leaked Rust allocation
        # per refused attempt, which is once per login against a misconfigured
        # tenant. Built first, a refusal leaves the exchange intact: ``__del__``
        # still releases it, and a caller who fixes the parameters can retry.
        secret = _password_bytes(password)
        ksf_handle = ksf._build(self._lib)
        try:
            handle = self._consume()
            record = self._lib.axiam_opaque_registration_finish(
                handle,
                secret,
                registration_response.encode("utf-8"),
                ksf_handle,
                None,
            )
            return _take(self._lib, record)
        finally:
            self._lib.axiam_opaque_ksf_free(ksf_handle)


class LoginExchange(_Exchange):
    """One in-flight login."""

    _free_name = "axiam_opaque_login_free"

    @property
    def ke1(self) -> str:
        """Hex ``KE1``, for ``login/start``."""
        return self._first

    def finish(self, password: str, ke2: str, ksf: KsfParams) -> str:
        """Open the envelope, returning the hex ``KE3``.

        A failure here is the *whole* of the client's authentication check, and
        covers both halves of the mutual authentication: the envelope only opens
        under the right password, and ``KE2``'s MAC only verifies if the server
        actually holds the record. Nothing may be sent afterwards (§23.4
        rule 7) — so this raises :class:`AuthError`, not the
        :class:`NetworkError` every other NULL return in this module produces.

        The distinction is the whole reason this method does not simply defer to
        :func:`_take`. A wrong password, an account that does not exist and a
        server that does not hold the record are indistinguishable by design and
        are all authentication failures; a KSF the server named that this build
        cannot perform is a configuration problem, and reporting it as "invalid
        password" would send an operator looking in the wrong place.
        """
        # The key-stretching handle is built BEFORE the state is spent, and the
        # order is load-bearing. ``_build`` refuses an unrecognised function or
        # an out-of-range cost, and if the state had already been taken out of
        # its slot by then it could never be freed -- a leaked Rust allocation
        # per refused attempt, which is once per login against a misconfigured
        # tenant. Built first, a refusal leaves the exchange intact: ``__del__``
        # still releases it, and a caller who fixes the parameters can retry.
        secret = _password_bytes(password)
        ksf_handle = ksf._build(self._lib)
        try:
            handle = self._consume()
            ke3 = self._lib.axiam_opaque_login_finish(
                handle,
                secret,
                ke2.encode("utf-8"),
                ksf_handle,
                None,
                None,
            )
            if not ke3:
                raise AuthError(
                    "invalid credentials: "
                    + _last_error(self._lib, "the OPAQUE envelope did not open")
                )
            return _take(self._lib, ke3)
        finally:
            self._lib.axiam_opaque_ksf_free(ksf_handle)


def start_registration(password: str) -> RegistrationExchange:
    """Blind the password. The returned ``request`` goes to ``register/start``."""
    lib = _require()
    out = ctypes.c_void_p()
    handle = lib.axiam_opaque_registration_start(_password_bytes(password), ctypes.byref(out))
    if not handle:
        raise NetworkError(f"OPAQUE: {_last_error(lib, 'registration could not be started')}")
    return RegistrationExchange(lib, handle, _take(lib, out))


def start_login(password: str) -> LoginExchange:
    """Blind the password. The returned ``ke1`` goes to ``login/start``."""
    lib = _require()
    out = ctypes.c_void_p()
    handle = lib.axiam_opaque_login_start(_password_bytes(password), ctypes.byref(out))
    if not handle:
        raise NetworkError(f"OPAQUE: {_last_error(lib, 'login could not be started')}")
    return LoginExchange(lib, handle, _take(lib, out))
