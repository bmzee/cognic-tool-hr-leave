from __future__ import annotations

import hashlib
import inspect
import logging
from collections.abc import Awaitable, Callable, Mapping
from datetime import date
from typing import Any, Final, Literal

import oracledb

from .action_context import ActionContextClaims
from .config import Config
from .credential import CredentialRead, read_credential

logger = logging.getLogger(__name__)

OracleRefusalReason = Literal[
    "action_arguments_invalid",
    "subject_not_an_employee",
    "action_identity_stamp_failed",
    "action_execution_failed",
]

_PROXY_IDENTITY: Final[str] = "an_hr_writer"


def _refusal(reason: OracleRefusalReason, message: str) -> dict[str, Any]:
    return {"ok": False, "reason": reason, "message": message}


def _is_auth_error(exc: BaseException) -> bool:
    if getattr(exc, "full_code", "") == "ORA-01017":
        return True
    args = getattr(exc, "args", ())
    error = args[0] if args else None
    return getattr(error, "full_code", "") == "ORA-01017"


async def _default_connect(**kwargs: Any) -> Any:
    return await oracledb.connect_async(**kwargs)


async def _resolve_connect(connect_fn: Callable[..., Awaitable[Any] | Any], **kwargs: Any) -> Any:
    result = connect_fn(**kwargs)
    return await result if inspect.isawaitable(result) else result


def _parse_arguments(arguments: Mapping[str, Any]) -> tuple[date, date, str, str | None] | None:
    try:
        start_date = date.fromisoformat(arguments["start_date"])
        end_date = date.fromisoformat(arguments["end_date"])
        leave_type = arguments["leave_type"]
        reason = arguments.get("reason")
    except (KeyError, TypeError, ValueError):
        return None
    if (
        end_date < start_date
        or not isinstance(leave_type, str)
        or not leave_type.strip()
        or len(leave_type) > 30
        or (reason is not None and (not isinstance(reason, str) or len(reason) > 400))
    ):
        return None
    return start_date, end_date, leave_type, reason


async def execute_leave(
    *,
    cfg: Config,
    claims: ActionContextClaims,
    arguments: Mapping[str, Any],
    read_credential_fn: Callable[[str], CredentialRead] = read_credential,
    connect_fn: Callable[..., Awaitable[Any] | Any] = _default_connect,
) -> dict[str, Any]:
    parsed = _parse_arguments(arguments)
    if parsed is None:
        return _refusal("action_arguments_invalid", "the leave request fields are invalid")
    start_date, end_date, leave_type, reason = parsed
    subject_reference = hashlib.sha256(claims.sub.encode("utf-8")).hexdigest()

    credential = read_credential_fn(cfg.oracle_password_file)
    try:
        connection = await _resolve_connect(
            connect_fn,
            user=f"{cfg.oracle_user}[{_PROXY_IDENTITY}]",
            password=credential.password,
            dsn=cfg.oracle_dsn,
        )
    except Exception as exc:
        if not _is_auth_error(exc):
            logger.info(
                "hr_leave.connection_failed",
                extra={"exception_class": type(exc).__name__},
            )
            return _refusal("action_execution_failed", "the governed write could not connect")
        credential = read_credential_fn(cfg.oracle_password_file)
        try:
            connection = await _resolve_connect(
                connect_fn,
                user=f"{cfg.oracle_user}[{_PROXY_IDENTITY}]",
                password=credential.password,
                dsn=cfg.oracle_dsn,
            )
        except Exception as retry_exc:
            logger.info(
                "hr_leave.connection_failed_after_rotation",
                extra={"exception_class": type(retry_exc).__name__},
            )
            return _refusal("action_execution_failed", "the governed write could not connect")

    try:
        cursor = connection.cursor()
        try:
            try:
                await cursor.callproc("dbms_session.set_identifier", [subject_reference])
            except Exception as exc:
                logger.info(
                    "hr_leave.identity_stamp_failed",
                    extra={"exception_class": type(exc).__name__},
                )
                return _refusal(
                    "action_identity_stamp_failed",
                    "the database session could not be stamped; refusing before the write",
                )

            await cursor.execute(
                "SELECT employee_id FROM hr_app.subject_employee WHERE subject_reference = :subject_reference",
                subject_reference=subject_reference,
            )
            row = await cursor.fetchone()
            if row is None:
                return _refusal(
                    "subject_not_an_employee",
                    "the authenticated subject is not mapped to an employee",
                )

            outcome_var = cursor.var(str, size=16)
            request_id_var = cursor.var(str, size=64)
            await cursor.callproc(
                "hr_app.apply_leave",
                [
                    claims.approval_request_id,
                    claims.idempotency_key,
                    row[0],
                    start_date,
                    end_date,
                    leave_type,
                    reason,
                    subject_reference,
                    outcome_var,
                    request_id_var,
                ],
            )
            await connection.commit()
            outcome = outcome_var.getvalue()
            request_id = request_id_var.getvalue()
            if outcome not in {"inserted", "replayed"} or not isinstance(request_id, str):
                raise RuntimeError("procedure returned an invalid outcome")
            return {
                "ok": True,
                "request_id": request_id,
                "replayed": outcome == "replayed",
                "credential_rotation_ref": credential.rotation_ref,
            }
        finally:
            close_cursor = getattr(cursor, "close", None)
            if callable(close_cursor):
                close_result = close_cursor()
                if inspect.isawaitable(close_result):
                    await close_result
    except Exception as exc:
        logger.info(
            "hr_leave.execution_failed",
            extra={"exception_class": type(exc).__name__},
        )
        return _refusal("action_execution_failed", "the governed write could not be completed")
    finally:
        close_connection = getattr(connection, "close", None)
        if callable(close_connection):
            close_result = close_connection()
            if inspect.isawaitable(close_result):
                await close_result
