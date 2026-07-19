from __future__ import annotations

import asyncio
from typing import Any

import jwt
from jwt import PyJWKClient
from mcp.server.auth.provider import AccessToken, TokenVerifier

from .config import Config


class DevTokenVerifier(TokenVerifier):
    def __init__(self, cfg: Config) -> None:
        self._scopes = list(cfg.required_scopes)
        self._audience = cfg.oauth_audience or ""

    async def verify_token(self, token: str) -> AccessToken | None:
        if not token:
            return None
        return AccessToken(
            token=token,
            client_id="dev",
            scopes=self._scopes,
            expires_at=None,
            resource=self._audience,
        )


class JwtTokenVerifier(TokenVerifier):
    def __init__(self, cfg: Config) -> None:
        self._cfg = cfg
        self._jwks = PyJWKClient(cfg.oauth_jwks_uri)  # type: ignore[arg-type]

    def _verify_sync(self, token: str) -> dict[str, Any]:
        key = self._jwks.get_signing_key_from_jwt(token)
        return jwt.decode(
            token,
            key.key,
            algorithms=["RS256"],
            audience=self._cfg.oauth_audience,
            issuer=self._cfg.oauth_issuer,
            options={"require": ["exp", "iat", "nbf"]},
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        if not token:
            return None
        try:
            claims = await asyncio.to_thread(self._verify_sync, token)
            granted = _scopes_from_claims(claims)
        except Exception:
            return None
        if not self._cfg.required_scopes.issubset(granted):
            return None
        return AccessToken(
            token=token,
            client_id=str(claims.get("azp") or claims.get("client_id") or "unknown"),
            scopes=sorted(granted),
            expires_at=claims.get("exp"),
            resource=self._cfg.oauth_audience,
        )


def _scopes_from_claims(claims: dict[str, Any]) -> set[str]:
    raw = claims.get("scope") or claims.get("scp") or ""
    if isinstance(raw, str):
        return set(raw.split())
    if isinstance(raw, (list, tuple)) and all(isinstance(scope, str) for scope in raw):
        return set(raw)
    raise ValueError("malformed scope/scp claim")


def select_token_verifier(cfg: Config) -> TokenVerifier:
    return DevTokenVerifier(cfg) if cfg.auth_mode == "dev_insecure" else JwtTokenVerifier(cfg)
