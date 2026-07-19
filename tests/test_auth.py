from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from cognic_tool_hr_leave.auth import DevTokenVerifier, JwtTokenVerifier, select_token_verifier
from cognic_tool_hr_leave.config import Config

_ISSUER = "https://issuer.example/realms/bank"
_JWKS = "https://issuer.example/jwks"
_AUDIENCE = "cognic-tool-hr-leave"
_PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_PUBLIC_KEY = _PRIVATE_KEY.public_key()


def _cfg(*, auth_mode: str = "jwt") -> Config:
    return Config(
        oracle_dsn="db:1521/FREEPDB1",
        oracle_user="cognic",
        oracle_password_file="/run/secrets/oracle/password",
        replay_db_path=str(Path("/var/lib/cognic/replay.sqlite3")),
        auth_mode=auth_mode,
        oauth_issuer=_ISSUER,
        oauth_jwks_uri=_JWKS,
        oauth_audience=_AUDIENCE,
        required_scopes=frozenset({"hr_leave.write"}),
    )


class _FakeKey:
    def __init__(self, key: RSAPublicKey) -> None:
        self.key = key


def test_verifier_selection_tracks_the_configured_mode() -> None:
    assert isinstance(select_token_verifier(_cfg()), JwtTokenVerifier)
    assert isinstance(select_token_verifier(_cfg(auth_mode="dev_insecure")), DevTokenVerifier)


async def test_required_scope_is_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    verifier = JwtTokenVerifier(_cfg())

    def claims(_token: str) -> dict[str, Any]:
        return {"scope": "some.other.scope", "exp": 200, "iat": 100}

    monkeypatch.setattr(verifier, "_verify_sync", claims)
    assert await verifier.verify_token("signed") is None


@pytest.mark.parametrize("scope", [123, ["hr_leave.write", 1]])
async def test_malformed_scope_claim_refuses(
    scope: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    verifier = JwtTokenVerifier(_cfg())

    def claims(_token: str) -> dict[str, Any]:
        return {"scope": scope, "exp": 200, "iat": 100}

    monkeypatch.setattr(verifier, "_verify_sync", claims)
    assert await verifier.verify_token("signed") is None


async def test_real_rs256_decode_checks_issuer_audience_time_and_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    verifier = JwtTokenVerifier(_cfg())
    monkeypatch.setattr(
        verifier._jwks,
        "get_signing_key_from_jwt",
        lambda _token: _FakeKey(_PUBLIC_KEY),
    )
    now = int(time.time())
    token = jwt.encode(
        {
            "iss": _ISSUER,
            "aud": _AUDIENCE,
            "exp": now + 60,
            "iat": now - 1,
            "nbf": now - 1,
            "scope": "hr_leave.write",
            "azp": "cognic-harness",
        },
        _PRIVATE_KEY,
        algorithm="RS256",
    )
    verified = await verifier.verify_token(token)
    assert verified is not None
    assert verified.scopes == ["hr_leave.write"]
    assert verified.client_id == "cognic-harness"


async def test_dev_mode_still_rejects_an_empty_bearer() -> None:
    verifier = DevTokenVerifier(_cfg(auth_mode="dev_insecure"))
    assert await verifier.verify_token("") is None
    assert await verifier.verify_token("proof-only") is not None
