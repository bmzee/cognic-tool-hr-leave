from __future__ import annotations

import os
import uuid
from datetime import date

import oracledb
import pytest

from cognic_tool_hr_leave.config import Config
from cognic_tool_hr_leave.credential import read_credential


@pytest.mark.oracle
@pytest.mark.skipif(
    os.environ.get("COGNIC_RUN_ORACLE_INTEGRATION") != "1",
    reason="set COGNIC_RUN_ORACLE_INTEGRATION=1 for the live Oracle negative",
)
async def test_writer_proxy_cannot_insert_directly() -> None:
    cfg = Config.from_env()
    credential = read_credential(cfg.oracle_password_file)
    connection = await oracledb.connect_async(
        user=f"{cfg.oracle_user}[an_hr_writer]",
        password=credential.password,
        dsn=cfg.oracle_dsn,
    )
    try:
        with connection.cursor() as cursor:
            with pytest.raises(oracledb.DatabaseError) as exc:
                await cursor.execute(
                    "INSERT INTO hr_app.leave_requests "
                    "(request_id, idempotency_key, employee_id, start_date, end_date, "
                    "leave_type, requested_by) VALUES "
                    "('negative-only', 'negative-only', 103, DATE '2026-08-03', "
                    "DATE '2026-08-04', 'annual', '0')"
                )
        error = exc.value.args[0]
        assert getattr(error, "full_code", "") == "ORA-01031"
    finally:
        await connection.close()


@pytest.mark.oracle
@pytest.mark.skipif(
    os.environ.get("COGNIC_RUN_ORACLE_INTEGRATION") != "1",
    reason="set COGNIC_RUN_ORACLE_INTEGRATION=1 for the live Oracle idempotency proof",
)
async def test_procedure_replay_keeps_exactly_one_business_row() -> None:
    cfg = Config.from_env()
    credential = read_credential(cfg.oracle_password_file)
    request_id = uuid.uuid4().hex
    second_request_id = uuid.uuid4().hex
    idempotency_key = uuid.uuid4().hex
    connection = await oracledb.connect_async(
        user=f"{cfg.oracle_user}[an_hr_writer]",
        password=credential.password,
        dsn=cfg.oracle_dsn,
    )
    try:
        with connection.cursor() as cursor:
            first_outcome = cursor.var(str, size=16)
            first_request = cursor.var(str, size=64)
            await cursor.callproc(
                "hr_app.apply_leave",
                [
                    request_id,
                    idempotency_key,
                    103,
                    date(2026, 8, 3),
                    date(2026, 8, 4),
                    "annual",
                    "integration",
                    "0" * 64,
                    first_outcome,
                    first_request,
                ],
            )
            second_outcome = cursor.var(str, size=16)
            second_request = cursor.var(str, size=64)
            await cursor.callproc(
                "hr_app.apply_leave",
                [
                    second_request_id,
                    idempotency_key,
                    103,
                    date(2026, 8, 3),
                    date(2026, 8, 4),
                    "annual",
                    "integration",
                    "0" * 64,
                    second_outcome,
                    second_request,
                ],
            )
            await connection.commit()
        assert first_outcome.getvalue() == "inserted"
        assert second_outcome.getvalue() == "replayed"
        assert first_request.getvalue() == request_id
        assert second_request.getvalue() == request_id
    finally:
        await connection.close()
