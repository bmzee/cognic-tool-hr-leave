from __future__ import annotations

import pytest

from cognic_tool_hr_leave.config import Config, ConfigError


def _valid_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in tuple(__import__("os").environ):
        if key.startswith("COGNIC_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("COGNIC_ORACLE_DSN", "db:1521/FREEPDB1")
    monkeypatch.setenv("COGNIC_ORACLE_USER", "cognic")
    monkeypatch.setenv("COGNIC_ORACLE_PASSWORD_FILE", "/run/secrets/oracle/password")
    monkeypatch.setenv("COGNIC_ACTION_REPLAY_DB", "/var/lib/cognic/action-jti.sqlite3")
    monkeypatch.setenv("COGNIC_OAUTH_ISSUER", "https://issuer.example/realms/bank")
    monkeypatch.setenv("COGNIC_OAUTH_JWKS_URI", "https://issuer.example/jwks")
    monkeypatch.setenv("COGNIC_OAUTH_AUDIENCE", "cognic-tool-hr-leave")


def test_config_requires_file_credential_and_persisted_replay_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _valid_env(monkeypatch)
    cfg = Config.from_env()
    assert cfg.oracle_password_file.endswith("/password")
    assert cfg.replay_db_path.endswith(".sqlite3")
    assert cfg.required_scopes == frozenset({"hr_leave.write"})


def test_legacy_password_env_refuses(monkeypatch: pytest.MonkeyPatch) -> None:
    _valid_env(monkeypatch)
    monkeypatch.setenv("COGNIC_ORACLE_PASSWORD", "not-logged")
    with pytest.raises(ConfigError, match="COGNIC_ORACLE_PASSWORD was removed"):
        Config.from_env()


def test_dev_insecure_is_dev_only(monkeypatch: pytest.MonkeyPatch) -> None:
    _valid_env(monkeypatch)
    monkeypatch.setenv("COGNIC_AUTH_MODE", "dev_insecure")
    with pytest.raises(ConfigError, match="requires COGNIC_ENV=dev"):
        Config.from_env()
