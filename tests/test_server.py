from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from cognic_tool_hr_leave.server import build_server


def _env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("COGNIC_ORACLE_DSN", "db:1521/FREEPDB1")
    monkeypatch.setenv("COGNIC_ORACLE_USER", "cognic")
    monkeypatch.setenv("COGNIC_ORACLE_PASSWORD_FILE", str(tmp_path / "password"))
    monkeypatch.setenv("COGNIC_ACTION_REPLAY_DB", str(tmp_path / "replay.sqlite3"))
    monkeypatch.setenv("COGNIC_AUTH_MODE", "dev_insecure")
    monkeypatch.setenv("COGNIC_ENV", "dev")
    monkeypatch.setenv("COGNIC_OAUTH_AUDIENCE", "cognic-tool-hr-leave")


async def test_public_schema_contains_only_the_four_business_fields(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _env(monkeypatch, tmp_path)
    server = build_server(as_issuer="http://127.0.0.1:9000")
    tools = await server.list_tools()
    assert [tool.name for tool in tools] == ["apply_leave"]
    schema = tools[0].inputSchema
    assert set(schema["properties"]) == {"start_date", "end_date", "leave_type", "reason"}
    assert "_cognic_action_context" not in repr(schema)


async def test_raw_kernel_token_reaches_the_service_without_entering_schema(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _env(monkeypatch, tmp_path)
    server = build_server(as_issuer="http://127.0.0.1:9000")
    captured: list[dict[str, Any]] = []

    async def run(*, arguments: dict[str, Any]) -> dict[str, Any]:
        captured.append(arguments)
        return {"ok": False, "reason": "test_refusal", "message": "test"}

    server._apply_leave_service.run = run  # type: ignore[method-assign]
    await server.call_tool(
        "apply_leave",
        {
            "start_date": "2026-08-03",
            "end_date": "2026-08-05",
            "leave_type": "annual",
            "reason": "family event",
            "_cognic_action_context": "kernel-token",
        },
    )
    assert captured[0]["_cognic_action_context"] == "kernel-token"
