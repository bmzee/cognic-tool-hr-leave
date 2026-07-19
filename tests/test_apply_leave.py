from __future__ import annotations

import hashlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from cognic_tool_hr_leave.action_context import canonical_bytes
from cognic_tool_hr_leave.apply_leave import ApplyLeaveService
from cognic_tool_hr_leave.replay import PersistedJtiStore


def _arguments(token: str) -> dict[str, Any]:
    return {
        "start_date": "2026-08-03",
        "end_date": "2026-08-05",
        "leave_type": "annual",
        "reason": "family event",
        "_cognic_action_context": token,
    }


@pytest.mark.parametrize(
    "key",
    [
        "employee_id",
        "employeeId",
        "target_employee_id",
        "employee_number",
        "employee_email",
        "requested_for",
        "subject",
    ],
)
async def test_employee_identifier_arguments_refuse_before_token_or_database(
    key: str, tmp_path: Path
) -> None:
    calls: list[str] = []

    async def execute(**_: Any) -> dict[str, Any]:
        calls.append("database")
        return {"ok": True}

    service = ApplyLeaveService(
        public_keys_loader=lambda: None,
        replay_store=PersistedJtiStore(tmp_path / "replay.sqlite3"),
        execute=execute,
        clock=lambda: 1_750_000_001,
    )
    result = await service.run(arguments={**_arguments("bad"), key: "someone-else"})
    assert result["reason"] == "employee_identifier_forbidden"
    assert calls == []


async def test_valid_token_binds_exact_arguments_and_executes_once(
    tmp_path: Path,
    rsa_key_pair: tuple[bytes, bytes],
    action_claims: dict[str, Any],
    mint_token: Callable[[dict[str, Any]], str],
) -> None:
    calls: list[dict[str, Any]] = []

    async def execute(**kwargs: Any) -> dict[str, Any]:
        calls.append(kwargs)
        return {"ok": True, "request_id": kwargs["claims"].approval_request_id}

    service = ApplyLeaveService(
        public_keys_loader=lambda: [rsa_key_pair[1]],
        replay_store=PersistedJtiStore(tmp_path / "replay.sqlite3"),
        execute=execute,
        clock=lambda: action_claims["iat"] + 1,
    )
    args = _arguments(mint_token(action_claims))
    first = await service.run(arguments=args)
    second = await service.run(arguments=args)
    assert first["ok"] is True
    assert second["reason"] == "action_context_replayed"
    assert len(calls) == 1
    assert calls[0]["arguments"] == {k: v for k, v in args.items() if not k.startswith("_")}


async def test_args_digest_is_over_received_args_minus_only_the_reserved_token(
    tmp_path: Path,
    rsa_key_pair: tuple[bytes, bytes],
    action_claims: dict[str, Any],
    mint_token: Callable[[dict[str, Any]], str],
) -> None:
    async def execute(**_: Any) -> dict[str, Any]:
        raise AssertionError("database must not run")

    claims = dict(action_claims)
    claims["args_sha256"] = hashlib.sha256(canonical_bytes({"different": True})).hexdigest()
    service = ApplyLeaveService(
        public_keys_loader=lambda: [rsa_key_pair[1]],
        replay_store=PersistedJtiStore(tmp_path / "replay.sqlite3"),
        execute=execute,
        clock=lambda: action_claims["iat"] + 1,
    )
    result = await service.run(arguments=_arguments(mint_token(claims)))
    assert result["reason"] == "action_context_args_mismatch"


async def test_missing_public_key_or_token_refuses_value_free(tmp_path: Path) -> None:
    service = ApplyLeaveService(
        public_keys_loader=lambda: None,
        replay_store=PersistedJtiStore(tmp_path / "replay.sqlite3"),
        execute=lambda **_: None,  # type: ignore[arg-type]
        clock=lambda: 1,
    )
    result = await service.run(arguments=_arguments("secret-token-marker"))
    assert result["reason"] == "action_context_missing_or_invalid"
    assert "secret-token-marker" not in repr(result)
