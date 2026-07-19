from __future__ import annotations

import pathlib
import tomllib
from typing import Any

_ROOT = pathlib.Path(__file__).resolve().parents[1]


def _manifest() -> dict[str, Any]:
    return tomllib.loads((_ROOT / "cognic-pack-manifest.toml").read_text())


def _pyproject() -> dict[str, Any]:
    return tomllib.loads((_ROOT / "pyproject.toml").read_text())


def test_pack_is_one_high_risk_action_tool() -> None:
    manifest = _manifest()
    assert manifest["pack"] == {
        "pack_id": "cognic-tool-hr-leave",
        "schema_version": 1,
        "kind": "tool",
    }
    assert manifest["risk_tier"]["tier"] == "high_risk_custom"
    assert manifest["tool"]["cognic"]["tools"] == [
        {"name": "apply_leave", "capability_class": "action"}
    ]


def test_governance_and_mcp_scope_are_exact() -> None:
    manifest = _manifest()
    assert manifest["data_governance"] == {
        "data_classes": ["internal"],
        "purpose": "transaction_processing",
        "retention_policy": "none",
        "egress_allow_list": [],
    }
    assert manifest["tool"]["cognic"]["mcp"]["scopes"] == ["hr_leave.write"]


def test_entry_point_and_manifest_wheel_path() -> None:
    project = _pyproject()
    assert project["project"]["version"] == "0.1.0"
    assert project["project"]["entry-points"]["cognic.tools"] == {
        "hr_leave": "cognic_tool_hr_leave:SERVER_DESCRIPTOR"
    }
    force = project["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"]
    assert force["cognic-pack-manifest.toml"] == ("cognic_tool_hr_leave/cognic-pack-manifest.toml")
