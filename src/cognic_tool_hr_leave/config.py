from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


class ConfigError(RuntimeError):
    """The deployment configuration is missing or unsafe."""


@dataclass(frozen=True)
class Config:
    oracle_dsn: str
    oracle_user: str
    oracle_password_file: str
    replay_db_path: str
    auth_mode: str
    oauth_issuer: str | None
    oauth_jwks_uri: str | None
    oauth_audience: str | None
    required_scopes: frozenset[str]

    @staticmethod
    def from_env() -> "Config":
        def required(name: str) -> str:
            value = os.environ.get(name)
            if not value:
                raise ConfigError(f"missing required env {name}")
            return value

        if os.environ.get("COGNIC_ORACLE_PASSWORD") is not None:
            raise ConfigError(
                "COGNIC_ORACLE_PASSWORD was removed; mount a credential file and set "
                "COGNIC_ORACLE_PASSWORD_FILE"
            )

        auth_mode = os.environ.get("COGNIC_AUTH_MODE", "jwt")
        if auth_mode == "dev_insecure" and os.environ.get("COGNIC_ENV") != "dev":
            raise ConfigError("COGNIC_AUTH_MODE=dev_insecure requires COGNIC_ENV=dev")
        if auth_mode not in {"jwt", "dev_insecure"}:
            raise ConfigError(f"invalid COGNIC_AUTH_MODE {auth_mode!r}")

        issuer = os.environ.get("COGNIC_OAUTH_ISSUER")
        jwks_uri = os.environ.get("COGNIC_OAUTH_JWKS_URI")
        audience = os.environ.get("COGNIC_OAUTH_AUDIENCE")
        if auth_mode == "jwt" and not (issuer and jwks_uri and audience):
            raise ConfigError(
                "COGNIC_AUTH_MODE=jwt requires COGNIC_OAUTH_ISSUER, "
                "COGNIC_OAUTH_JWKS_URI, and COGNIC_OAUTH_AUDIENCE"
            )

        scopes = frozenset(
            scope.strip()
            for scope in os.environ.get("COGNIC_REQUIRED_SCOPES", "hr_leave.write").split(",")
            if scope.strip()
        )
        if not scopes:
            raise ConfigError("COGNIC_REQUIRED_SCOPES must contain at least one scope")

        replay_path = required("COGNIC_ACTION_REPLAY_DB")
        if replay_path == ":memory:" or not Path(replay_path).is_absolute():
            raise ConfigError("COGNIC_ACTION_REPLAY_DB must be an absolute persistent file path")

        return Config(
            oracle_dsn=required("COGNIC_ORACLE_DSN"),
            oracle_user=required("COGNIC_ORACLE_USER"),
            oracle_password_file=required("COGNIC_ORACLE_PASSWORD_FILE"),
            replay_db_path=replay_path,
            auth_mode=auth_mode,
            oauth_issuer=issuer,
            oauth_jwks_uri=jwks_uri,
            oauth_audience=audience,
            required_scopes=scopes,
        )
