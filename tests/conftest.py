from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from joserfc import jws
from joserfc.jwk import RSAKey

from cognic_tool_hr_leave.action_context import canonical_bytes


@pytest.fixture
def rsa_key_pair() -> tuple[bytes, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


@pytest.fixture
def action_claims() -> dict[str, Any]:
    arguments = {
        "start_date": "2026-08-03",
        "end_date": "2026-08-05",
        "leave_type": "annual",
        "reason": "family event",
    }
    return {
        "iss": "cognic-agentos",
        "aud": "cognic-tool-hr-leave/apply_leave",
        "sub": "https://idp.example/realms/bank|analyst.amir",
        "act": "cognic-agent-bank-assistant",
        "tenant_id": "bank-a",
        "action_id": "cognic-tool-hr-leave/apply_leave",
        "args_sha256": hashlib.sha256(canonical_bytes(arguments)).hexdigest(),
        "approval_request_id": "56b7871b-8861-4f25-a95b-0ac6781742df",
        "idempotency_key": "9" * 64,
        "jti": "jti-001",
        "iat": 1_750_000_000,
        "exp": 1_750_000_120,
    }


@pytest.fixture
def mint_token(rsa_key_pair: tuple[bytes, bytes]) -> Callable[[dict[str, Any]], str]:
    private_pem, _ = rsa_key_pair

    def _mint(claims: dict[str, Any]) -> str:
        return jws.serialize_compact(
            {"alg": "RS256"},
            canonical_bytes(claims),
            RSAKey.import_key(private_pem),
        )

    return _mint
