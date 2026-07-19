from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from cognic_tool_hr_leave.action_context import ActionContextClaims
from cognic_tool_hr_leave.config import Config
from cognic_tool_hr_leave.credential import CredentialRead
from cognic_tool_hr_leave.oracle import execute_leave


class FakeOracleError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__("value-free")
        self.full_code = code


class _Var:
    def __init__(self, value: str = "") -> None:
        self.value = value

    def getvalue(self) -> str:
        return self.value


class FakeCursor:
    def __init__(
        self, events: list[Any], *, employee: int | None = 103, outcome: str = "inserted"
    ) -> None:
        self.events = events
        self.employee = employee
        self.outcome = outcome

    async def __aenter__(self) -> "FakeCursor":
        return self

    async def __aexit__(self, *_: Any) -> None:
        return None

    def var(self, _kind: Any, *, size: int | None = None) -> _Var:
        del size
        return _Var()

    async def callproc(self, name: str, params: list[Any]) -> None:
        self.events.append(("callproc", name, list(params)))
        if name == "dbms_session.set_identifier":
            return
        params[-2].value = self.outcome
        params[-1].value = "original-request-id" if self.outcome == "replayed" else params[0]

    async def execute(self, sql: str, **binds: Any) -> None:
        self.events.append(("execute", sql, binds))

    async def fetchone(self) -> tuple[int] | None:
        return None if self.employee is None else (self.employee,)


class FakeConnection:
    def __init__(self, cursor: FakeCursor, events: list[Any]) -> None:
        self._cursor = cursor
        self.events = events

    async def __aenter__(self) -> "FakeConnection":
        return self

    async def __aexit__(self, *_: Any) -> None:
        return None

    def cursor(self) -> FakeCursor:
        return self._cursor

    async def commit(self) -> None:
        self.events.append("commit")


@pytest.fixture
def cfg() -> Config:
    return Config(
        oracle_dsn="db:1521/FREEPDB1",
        oracle_user="cognic",
        oracle_password_file="/run/secrets/oracle/password",
        replay_db_path="/var/lib/cognic/replay.sqlite3",
        auth_mode="jwt",
        oauth_issuer="https://issuer.example",
        oauth_jwks_uri="https://issuer.example/jwks",
        oauth_audience="cognic-tool-hr-leave",
        required_scopes=frozenset({"hr_leave.write"}),
    )


@pytest.fixture
def claims() -> ActionContextClaims:
    return ActionContextClaims(
        iss="cognic-agentos",
        aud="cognic-tool-hr-leave/apply_leave",
        sub="https://idp.example/realms/bank|analyst.amir",
        act="agent",
        tenant_id="bank-a",
        action_id="cognic-tool-hr-leave/apply_leave",
        args_sha256="a" * 64,
        approval_request_id="56b7871b-8861-4f25-a95b-0ac6781742df",
        idempotency_key="9" * 64,
        jti="jti-1",
        iat=100,
        exp=200,
    )


async def test_identity_stamp_precedes_mapping_and_procedure_and_uses_proxy(
    cfg: Config, claims: ActionContextClaims
) -> None:
    events: list[Any] = []
    cursor = FakeCursor(events)
    connect_calls: list[dict[str, Any]] = []

    def connect(**kwargs: Any) -> FakeConnection:
        connect_calls.append(kwargs)
        return FakeConnection(cursor, events)

    result = await execute_leave(
        cfg=cfg,
        claims=claims,
        arguments={
            "start_date": "2026-08-03",
            "end_date": "2026-08-05",
            "leave_type": "annual",
            "reason": "family event",
        },
        read_credential_fn=lambda _: CredentialRead("local-test-value", "rotation-1"),
        connect_fn=connect,
    )

    subject_ref = __import__("hashlib").sha256(claims.sub.encode()).hexdigest()
    assert connect_calls[0]["user"] == "cognic[an_hr_writer]"
    assert events[0] == ("callproc", "dbms_session.set_identifier", [subject_ref])
    assert events[1][0:2] == (
        "execute",
        "SELECT employee_id FROM hr_app.subject_employee WHERE subject_reference = :subject_reference",
    )
    assert events[2][0:2] == ("callproc", "hr_app.apply_leave")
    assert events[2][2][0] == claims.approval_request_id
    assert events[2][2][1] == claims.idempotency_key
    assert events[2][2][7] == subject_ref
    assert claims.sub not in repr(events)
    assert result == {
        "ok": True,
        "request_id": claims.approval_request_id,
        "replayed": False,
        "credential_rotation_ref": "rotation-1",
    }


async def test_replayed_outcome_returns_the_original_request_id(
    cfg: Config, claims: ActionContextClaims
) -> None:
    events: list[Any] = []
    cursor = FakeCursor(events, outcome="replayed")
    result = await execute_leave(
        cfg=cfg,
        claims=claims,
        arguments={"start_date": "2026-08-03", "end_date": "2026-08-05", "leave_type": "annual"},
        read_credential_fn=lambda _: CredentialRead("local-test-value", "rotation-1"),
        connect_fn=lambda **_: FakeConnection(cursor, events),
    )
    assert result["request_id"] == "original-request-id"
    assert result["replayed"] is True


async def test_missing_mapping_and_stamp_failure_refuse_before_write(
    cfg: Config, claims: ActionContextClaims
) -> None:
    events: list[Any] = []
    cursor = FakeCursor(events, employee=None)
    result = await execute_leave(
        cfg=cfg,
        claims=claims,
        arguments={"start_date": "2026-08-03", "end_date": "2026-08-05", "leave_type": "annual"},
        read_credential_fn=lambda _: CredentialRead("local-test-value", "rotation-1"),
        connect_fn=lambda **_: FakeConnection(cursor, events),
    )
    assert result["reason"] == "subject_not_an_employee"
    assert not any(
        e[0:2] == ("callproc", "hr_app.apply_leave") for e in events if isinstance(e, tuple)
    )

    class StampFailCursor(FakeCursor):
        async def callproc(self, name: str, params: list[Any]) -> None:
            self.events.append(("callproc", name, list(params)))
            raise FakeOracleError("ORA-20000")

    failed_events: list[Any] = []
    result = await execute_leave(
        cfg=cfg,
        claims=claims,
        arguments={"start_date": "2026-08-03", "end_date": "2026-08-05", "leave_type": "annual"},
        read_credential_fn=lambda _: CredentialRead("local-test-value", "rotation-1"),
        connect_fn=lambda **_: FakeConnection(StampFailCursor(failed_events), failed_events),
    )
    assert result["reason"] == "action_identity_stamp_failed"
    assert len(failed_events) == 1


async def test_auth_failure_re_reads_once_then_uses_fresh_rotation(
    cfg: Config, claims: ActionContextClaims
) -> None:
    reads = iter(
        [
            CredentialRead("old-local-test-value", "rotation-old"),
            CredentialRead("new-local-test-value", "rotation-new"),
        ]
    )
    seen_passwords: list[str] = []
    events: list[Any] = []

    def connect(**kwargs: Any) -> FakeConnection:
        seen_passwords.append(kwargs["password"])
        if len(seen_passwords) == 1:
            raise FakeOracleError("ORA-01017")
        return FakeConnection(FakeCursor(events), events)

    result = await execute_leave(
        cfg=replace(cfg),
        claims=claims,
        arguments={"start_date": "2026-08-03", "end_date": "2026-08-05", "leave_type": "annual"},
        read_credential_fn=lambda _: next(reads),
        connect_fn=connect,
    )
    assert seen_passwords == ["old-local-test-value", "new-local-test-value"]
    assert result["credential_rotation_ref"] == "rotation-new"
