from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from cognic_tool_hr_leave.action_context import (
    ActionContextRefusal,
    verify_action_context,
)


def test_verifies_the_exact_kernel_action_context(
    rsa_key_pair: tuple[bytes, bytes],
    action_claims: dict[str, Any],
    mint_token: Callable[[dict[str, Any]], str],
) -> None:
    claims = verify_action_context(
        token=mint_token(action_claims),
        public_keys_pem=[rsa_key_pair[1]],
        expected_aud="cognic-tool-hr-leave/apply_leave",
        now=action_claims["iat"],
    )
    assert claims.sub == action_claims["sub"]
    assert claims.idempotency_key == "9" * 64


@pytest.mark.parametrize("mutation", ["missing", "extra", "bool-time", "issuer"])
def test_claim_shape_is_exact_and_fail_closed(
    mutation: str,
    rsa_key_pair: tuple[bytes, bytes],
    action_claims: dict[str, Any],
    mint_token: Callable[[dict[str, Any]], str],
) -> None:
    claims = dict(action_claims)
    if mutation == "missing":
        claims.pop("tenant_id")
    elif mutation == "extra":
        claims["scope_id"] = "hr"
    elif mutation == "bool-time":
        claims["iat"] = True
    else:
        claims["iss"] = "attacker"

    with pytest.raises(ActionContextRefusal) as exc:
        verify_action_context(
            token=mint_token(claims),
            public_keys_pem=[rsa_key_pair[1]],
            expected_aud="cognic-tool-hr-leave/apply_leave",
            now=1_750_000_001,
        )
    assert exc.value.reason == "action_context_claims_malformed"


def test_expiry_precedes_audience(
    rsa_key_pair: tuple[bytes, bytes],
    action_claims: dict[str, Any],
    mint_token: Callable[[dict[str, Any]], str],
) -> None:
    claims = dict(action_claims, aud="wrong", exp=1_750_000_001)
    with pytest.raises(ActionContextRefusal) as exc:
        verify_action_context(
            token=mint_token(claims),
            public_keys_pem=[rsa_key_pair[1]],
            expected_aud="cognic-tool-hr-leave/apply_leave",
            now=1_750_000_001,
        )
    assert exc.value.reason == "action_context_expired"


def test_signature_is_checked_before_payload_shape(
    rsa_key_pair: tuple[bytes, bytes],
    action_claims: dict[str, Any],
    mint_token: Callable[[dict[str, Any]], str],
) -> None:
    token = mint_token(action_claims)
    token = token[:-1] + ("A" if token[-1] != "A" else "B")
    with pytest.raises(ActionContextRefusal) as exc:
        verify_action_context(
            token=token,
            public_keys_pem=[rsa_key_pair[1]],
            expected_aud="cognic-tool-hr-leave/apply_leave",
            now=1_750_000_001,
        )
    assert exc.value.reason == "action_context_signature_invalid"
