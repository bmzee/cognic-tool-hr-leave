from __future__ import annotations

import os
from contextvars import ContextVar
from typing import Any, Final

from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from pydantic import AnyHttpUrl

from .action_context import ACTION_CONTEXT_ARGUMENT
from .apply_leave import ApplyLeaveService, build_service
from .auth import select_token_verifier
from .config import Config

_HOST = os.environ.get("COGNIC_MCP_HOST", "127.0.0.1")
_PORT = int(os.environ.get("COGNIC_MCP_PORT", "8765"))
_SERVER_URL = os.environ.get("COGNIC_MCP_SERVER_URL", "http://127.0.0.1:8765/mcp")
_RAW_ARGUMENTS: ContextVar[dict[str, Any] | None] = ContextVar(
    "cognic_hr_leave_raw_arguments", default=None
)
_PUBLIC_FIELDS: Final[frozenset[str]] = frozenset(
    {"start_date", "end_date", "leave_type", "reason"}
)


class GovernedActionMCP(FastMCP):
    """Preserve the kernel-only token without advertising it to the model."""

    def __init__(self, *args: Any, apply_leave_service: ApplyLeaveService, **kwargs: Any) -> None:
        self._apply_leave_service = apply_leave_service
        super().__init__(*args, **kwargs)

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        if name != "apply_leave":
            return await super().call_tool(name, arguments)
        marker = _RAW_ARGUMENTS.set(dict(arguments))
        try:
            public_arguments = {
                key: value for key, value in arguments.items() if key in _PUBLIC_FIELDS
            }
            return await super().call_tool(name, public_arguments)
        finally:
            _RAW_ARGUMENTS.reset(marker)


def build_server(*, as_issuer: str) -> GovernedActionMCP:
    cfg = Config.from_env()
    service = build_service(cfg)
    mcp = GovernedActionMCP(
        "cognic-tool-hr-leave",
        apply_leave_service=service,
        host=_HOST,
        port=_PORT,
        streamable_http_path="/mcp",
        json_response=False,
        stateless_http=False,
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(as_issuer),
            resource_server_url=AnyHttpUrl(_SERVER_URL),
            required_scopes=list(cfg.required_scopes),
        ),
        token_verifier=select_token_verifier(cfg),
    )

    @mcp.tool(
        name="apply_leave",
        description=(
            "Apply the authenticated employee's own leave after governed approval. "
            "Employee identity is derived server-side and cannot be supplied."
        ),
    )
    async def apply_leave(
        start_date: str,
        end_date: str,
        leave_type: str,
        reason: str | None = None,
    ) -> dict[str, Any]:
        del start_date, end_date, leave_type, reason
        raw = _RAW_ARGUMENTS.get()
        if raw is None:
            raw = {ACTION_CONTEXT_ARGUMENT: ""}
        return await service.run(arguments=raw)

    return mcp


if __name__ == "__main__":
    build_server(as_issuer=os.environ.get("COGNIC_MCP_AS_ISSUER", "http://127.0.0.1:9000")).run(
        transport="streamable-http"
    )
