from __future__ import annotations

from dataclasses import astuple

from cognic_agentos.core.agent.action_context import (  # type: ignore[import-untyped]
    ActionContextClaims as KernelClaims,
)
from cognic_agentos.core.agent.action_context import mint_action_context
from cognic_agentos.core.canonical import (  # type: ignore[import-untyped]
    canonical_bytes as kernel_canonical_bytes,
)

from cognic_tool_hr_leave.action_context import canonical_bytes, verify_action_context


def test_pack_verifies_a_real_kernel_mint(rsa_key_pair: tuple[bytes, bytes]) -> None:
    private_pem, public_pem = rsa_key_pair
    claims = KernelClaims(
        iss="cognic-agentos",
        aud="cognic-tool-hr-leave/apply_leave",
        sub="issuer|analyst.amir",
        act="agent",
        tenant_id="bank-a",
        action_id="cognic-tool-hr-leave/apply_leave",
        args_sha256="a" * 64,
        approval_request_id="56b7871b-8861-4f25-a95b-0ac6781742df",
        idempotency_key="9" * 64,
        jti="jti-wire",
        iat=100,
        exp=200,
    )
    token = mint_action_context(claims=claims, signing_key_pem=private_pem)
    verified = verify_action_context(
        token=token,
        public_keys_pem=[public_pem],
        expected_aud=claims.aud,
        now=101,
    )
    assert astuple(verified) == astuple(claims)


def test_json_primitive_canonical_form_matches_kernel() -> None:
    value = {"z": [1, True, None], "a": {"unicode": "bank"}}
    assert canonical_bytes(value) == kernel_canonical_bytes(value)
