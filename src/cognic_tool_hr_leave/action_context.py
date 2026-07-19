"""Pack-side verifier for the kernel's twelve-claim action-context JWS."""

from __future__ import annotations

import json
import math
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal

from joserfc import jws
from joserfc.errors import JoseError
from joserfc.jwk import RSAKey

ACTION_CONTEXT_ARGUMENT: Final[str] = "_cognic_action_context"
_ISSUER: Final[str] = "cognic-agentos"

ActionContextRefusalReason = Literal[
    "action_context_signature_invalid",
    "action_context_expired",
    "action_context_audience_mismatch",
    "action_context_claims_malformed",
]


@dataclass(frozen=True, slots=True)
class ActionContextClaims:
    iss: str
    aud: str
    sub: str
    act: str
    tenant_id: str
    action_id: str
    args_sha256: str
    approval_request_id: str
    idempotency_key: str
    jti: str
    iat: int
    exp: int


class ActionContextRefusal(RuntimeError):
    def __init__(self, *, reason: ActionContextRefusalReason, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason: ActionContextRefusalReason = reason


_STR_FIELDS: Final[tuple[str, ...]] = (
    "iss",
    "aud",
    "sub",
    "act",
    "tenant_id",
    "action_id",
    "args_sha256",
    "approval_request_id",
    "idempotency_key",
    "jti",
)
_INT_FIELDS: Final[tuple[str, ...]] = ("iat", "exp")
_CLAIM_KEYS: Final[frozenset[str]] = frozenset((*_STR_FIELDS, *_INT_FIELDS))


def _reject_unsafe_values(value: Any) -> None:
    if isinstance(value, tuple):
        raise TypeError("tuple is not allowed in the action-context canonical form")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("non-finite float is not allowed in the action-context canonical form")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("canonical object keys must be strings")
            _reject_unsafe_values(item)
    elif isinstance(value, list):
        for item in value:
            _reject_unsafe_values(item)


def canonical_bytes(value: Any) -> bytes:
    _reject_unsafe_values(value)
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def verify_action_context(
    *, token: str, public_keys_pem: Sequence[bytes], expected_aud: str, now: int
) -> ActionContextClaims:
    payload: bytes | None = None
    for pem in public_keys_pem:
        try:
            verified = jws.deserialize_compact(
                token,
                RSAKey.import_key(pem),
                algorithms=["RS256"],
            )
        except (JoseError, ValueError, TypeError):
            continue
        payload = verified.payload
        break
    if payload is None:
        raise ActionContextRefusal(
            reason="action_context_signature_invalid",
            detail=f"token did not verify under {len(public_keys_pem)} configured key(s)",
        )

    claims = _parse_claims(payload)
    if now >= claims.exp:
        raise ActionContextRefusal(
            reason="action_context_expired",
            detail=f"now={now} >= exp={claims.exp}",
        )
    if claims.aud != expected_aud:
        raise ActionContextRefusal(
            reason="action_context_audience_mismatch",
            detail="token audience does not name this tool",
        )
    return claims


def _malformed(detail: str) -> ActionContextRefusal:
    return ActionContextRefusal(reason="action_context_claims_malformed", detail=detail)


def _parse_claims(payload: bytes) -> ActionContextClaims:
    try:
        parsed = json.loads(payload)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise _malformed("payload is not valid JSON") from exc
    if not isinstance(parsed, dict):
        raise _malformed("payload JSON root is not an object")
    if set(parsed) != _CLAIM_KEYS:
        raise _malformed("claims key-set mismatch")
    for field in _STR_FIELDS:
        if not isinstance(parsed[field], str):
            raise _malformed(f"claim {field!r} must be str")
    for field in _INT_FIELDS:
        value = parsed[field]
        if isinstance(value, bool) or not isinstance(value, int):
            raise _malformed(f"claim {field!r} must be int")
    if parsed["iss"] != _ISSUER:
        raise _malformed(f"claim 'iss' must equal {_ISSUER!r}")
    return ActionContextClaims(**parsed)
