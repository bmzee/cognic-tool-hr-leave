from __future__ import annotations

import pathlib
import re
import tomllib

_ROOT = pathlib.Path(__file__).resolve().parents[1]
_WORKFLOW = (_ROOT / ".github/workflows/sign-and-publish.yml").read_text()
_RELEASE = (_ROOT / "release.sh").read_text()


def test_release_request_is_duplicate_safe_and_version_locked() -> None:
    version = tomllib.loads((_ROOT / "pyproject.toml").read_text())["project"]["version"]
    assert "workflow_dispatch:" in _WORKFLOW and "version:" in _WORKFLOW
    assert 'default: "0.1.0"' in _WORKFLOW
    assert "environment: release" in _WORKFLOW
    assert "refs/heads/main" in _WORKFLOW
    assert "requested version does not match pyproject.toml" in _WORKFLOW
    assert "release tag already exists" in _WORKFLOW
    assert "GitHub release already exists" in _WORKFLOW
    assert f'VERSION="{version}"' in _RELEASE


def test_supply_chain_toolchain_is_checksum_pinned() -> None:
    for tool in ("COSIGN", "SYFT", "GRYPE"):
        assert re.search(rf"{tool}_VERSION=[0-9]", _WORKFLOW)
        assert re.search(rf"{tool}_SHA256=[0-9a-f]{{64}}", _WORKFLOW)
    assert "pip-licenses --version" in _WORKFLOW
    assert "uv sync --frozen --extra dev" in _WORKFLOW


def test_private_key_custody_and_trust_root_derivation_are_load_bearing() -> None:
    assert "secrets.COSIGN_PRIVATE_KEY" in _WORKFLOW
    assert "secrets.COSIGN_PASSWORD" in _WORKFLOW
    assert "cosign public-key --key" in _WORKFLOW
    assert "cmp -s" in _WORKFLOW and "cosign.pub" in _WORKFLOW
    assert "Remove the provisioned private key" in _WORKFLOW
    assert "if: always()" in _WORKFLOW


def test_release_path_builds_signs_verifies_and_publishes_without_jws() -> None:
    assert "uv build --wheel" in _RELEASE
    assert "agentos sign --bundle" in _RELEASE
    assert "agentos verify --trust-root cosign.pub" in _RELEASE
    assert "gh release create" in _RELEASE
    assert "agent-card" not in _RELEASE.lower()
    assert "jws" not in _RELEASE.lower()
