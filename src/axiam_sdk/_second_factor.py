"""CONTRACT.md §5.2 rule 4 (contract 1.77) — the proof of a second factor an account already has."""

from __future__ import annotations

from typing import Any

from pydantic import SecretStr

from axiam_sdk._webauthn import coerce_authenticator_response

__all__ = ["SecondFactorProof"]


class SecondFactorProof:
    """The ``factor_proof`` of a change to the caller's own sign-in factors or provider links.

    It is a code of the authenticator app (:meth:`totp`) **or** a signed passkey challenge
    (:meth:`webauthn`), never both and never half of one. A change that needs it and lacks it
    raises :class:`~axiam_sdk.SecondFactorRequired`. Every proof works once.
    """

    def __init__(self, body: dict[str, Any]) -> None:
        """Use :meth:`totp` or :meth:`webauthn`."""
        self._proof = body

    @staticmethod
    def totp(code: SecretStr | str) -> SecondFactorProof:
        """A code of the account's authenticator app."""
        return SecondFactorProof({"totp_code": SecretStr(_reveal(code))})

    @staticmethod
    def webauthn(
        *, state_token: SecretStr | str, response: dict[str, Any] | str
    ) -> SecondFactorProof:
        """The answer to ``webauthn_step_up_start``: its ``state_token`` and the
        authenticator's ``response`` to its challenge."""
        return SecondFactorProof(
            {
                "state_token": SecretStr(_reveal(state_token)),
                "response": coerce_authenticator_response(response, "factor_proof"),
            }
        )

    def __repr__(self) -> str:
        """Nothing of the proof."""
        return "SecondFactorProof(**********)"

    def _body(self) -> dict[str, Any]:
        """The JSON member, with the secrets revealed for the transport."""
        return {
            k: v.get_secret_value() if isinstance(v, SecretStr) else v
            for k, v in self._proof.items()
        }


def _reveal(value: SecretStr | str) -> str:
    """The plain value."""
    return value.get_secret_value() if isinstance(value, SecretStr) else value


def proof_members(
    current_password: SecretStr | str | None = None,
    step_up_token: SecretStr | str | None = None,
    factor_proof: SecondFactorProof | None = None,
) -> dict[str, Any]:
    """The body members of the proofs the caller gave; one it did not give is omitted."""
    members: dict[str, Any] = {}
    if current_password is not None:
        members["current_password"] = _reveal(current_password)
    if step_up_token is not None:
        members["step_up_token"] = _reveal(step_up_token)
    if factor_proof is not None:
        members["factor_proof"] = factor_proof._body()
    return members
