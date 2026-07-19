"""Cognic HR leave governed-action MCP tool pack."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class _ServerDescriptor:
    cognic_pack_kind: str = "mcp_server"
    pack_id: str = "cognic-tool-hr-leave"


SERVER_DESCRIPTOR = _ServerDescriptor()
