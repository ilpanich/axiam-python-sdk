"""CONTRACT.md §11.2 rule 15 — the limits of a check, applied before any request.

The server evaluates at most :data:`MAX_BATCH_CHECKS` items in one batch, and an ``action`` or
``scope`` of at most :data:`MAX_NAME_BYTES` bytes of UTF-8. This SDK refuses more; it does not
split a batch or cut a name.
"""

from __future__ import annotations

from collections.abc import Sequence

from axiam_sdk.management._errors import local_refusal

MAX_BATCH_CHECKS = 100
MAX_NAME_BYTES = 256


def require_within_limits(operation: str, names: Sequence[tuple[str, str | None]]) -> None:
    """Refuse a check the server would not evaluate.

    Args:
        operation: The operation named in the error.
        names: The ``(action, scope)`` of each item.

    Raises:
        ValidationError: too many items, or an over-long name.
    """
    if len(names) > MAX_BATCH_CHECKS:
        raise local_refusal(
            operation, "checks", f"at most {MAX_BATCH_CHECKS} checks fit in one batch"
        )
    for action, scope in names:
        for field, value in (("action", action), ("scope", scope)):
            if value is not None and len(value.encode("utf-8", "surrogatepass")) > MAX_NAME_BYTES:
                raise local_refusal(
                    operation, field, f"is longer than {MAX_NAME_BYTES} bytes of UTF-8"
                )
