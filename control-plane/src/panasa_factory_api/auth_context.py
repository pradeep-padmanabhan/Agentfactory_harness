"""Audit correlation for an authenticated request (G3, D16-E).

``authorize`` binds the request's ``AuthCorrelation`` once it is authenticated; the Factory
worker pool copies the request context to its workers (``offload.off``) so that every audit
event written for the request carries the identity-provider correlation ids (subject, token
id, origin token id, app client id, method). The token itself is NEVER part of it.

Local (LOCAL_MOCK) authentication binds nothing, so local audit events are unchanged."""

import contextvars
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class AuthCorrelation:
    """Identity-provider correlation ids for audit. Never the token or any claim value
    beyond these identifiers."""

    auth_method: str  # "cognito"
    subject: str  # IdP ``sub``
    token_id: str  # ``jti``
    origin_token_id: str | None  # Cognito ``origin_jti`` (refresh-token lineage)
    client_id: str  # app client the token was issued to

    def audit_attributes(self) -> dict[str, str]:
        out = {
            "auth_method": self.auth_method,
            "auth_subject": self.subject,
            "auth_token_id": self.token_id,
            "auth_client_id": self.client_id,
        }
        if self.origin_token_id is not None:
            out["auth_origin_token_id"] = self.origin_token_id
        return out


_CURRENT: contextvars.ContextVar[AuthCorrelation | None] = contextvars.ContextVar(
    "factory_auth_correlation", default=None
)


def bind_auth(correlation: AuthCorrelation | None) -> None:
    _CURRENT.set(correlation)


def current_auth() -> AuthCorrelation | None:
    return _CURRENT.get()


__all__ = ["AuthCorrelation", "bind_auth", "current_auth"]
