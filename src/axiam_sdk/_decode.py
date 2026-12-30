"""Reading a server answer into a model without repeating it (contract 1.76).

pydantic's ``ValidationError`` quotes its input, and a ``json`` error keeps the whole body. An
answer can hold a secret or personal data, so neither leaves the SDK: a caller gets a
``NetworkError`` that names the operation and the members that did not fit, with no cause and
no context.
"""

from __future__ import annotations

import functools
from collections.abc import Callable
from typing import ParamSpec, TypeVar

from pydantic import ValidationError

from axiam_sdk._errors import NetworkError

_R = TypeVar("_R")
_T = TypeVar("_T")
_P = ParamSpec("_P")


def decode(operation: str, build: Callable[[_R], _T], answer: _R) -> _T:
    """``build(answer)``; an answer it cannot read raises a ``NetworkError``.

    Args:
        operation: The operation's name, for the message.
        build: Reads ``answer`` (a parsed body, or the response itself).
        answer: What the server sent.

    Raises:
        NetworkError: naming ``operation`` and member names, never a value.
    """
    members: list[str] = []
    try:
        return build(answer)
    except ValidationError as error:
        # A declared member name only: deeper parts of a location can be keys of the answer.
        members = sorted(
            {
                item["loc"][0]
                for item in error.errors(include_input=False, include_context=False)
                if item["loc"] and isinstance(item["loc"][0], str)
            }
        )
    except (KeyError, TypeError, AttributeError, ValueError):
        pass
    # Raised outside the ``except`` blocks, so that the error above is not its context.
    named = f" (members: {', '.join(members)})" if members else ""
    raise NetworkError(f"{operation}: the answer could not be decoded{named}")


def reads_answer(operation: str) -> Callable[[Callable[_P, _T]], Callable[_P, _T]]:
    """:func:`decode` as a decorator, for a function that reads a server answer.

    A missing or mistyped member, or a body that is not JSON, raises the same
    ``NetworkError``; every other exception passes unchanged.
    """

    def wrap(read: Callable[_P, _T]) -> Callable[_P, _T]:
        """``read``, reporting an answer it cannot read."""

        @functools.wraps(read)
        def reading(*args: _P.args, **kwargs: _P.kwargs) -> _T:
            """``read``, through :func:`decode`."""
            return decode(operation, lambda _: read(*args, **kwargs), None)

        return reading

    return wrap
