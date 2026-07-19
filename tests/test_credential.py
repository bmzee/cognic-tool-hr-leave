from __future__ import annotations

import os
from pathlib import Path

import pytest

from cognic_tool_hr_leave.credential import CredentialFileError, read_credential


def test_reads_one_trailing_newline_and_returns_nonsecret_rotation_ref(tmp_path: Path) -> None:
    path = tmp_path / "password"
    path.write_text("local-test-value\n")
    read = read_credential(str(path))
    assert read.password == "local-test-value"
    assert "T" in read.rotation_ref


def test_kubernetes_data_symlink_inside_mount_is_allowed(tmp_path: Path) -> None:
    revision = tmp_path / "..2026_07_19"
    revision.mkdir()
    (revision / "password").write_text("local-test-value")
    os.symlink(revision.name, tmp_path / "..data")
    os.symlink("..data/password", tmp_path / "password")
    assert read_credential(str(tmp_path / "password")).password == "local-test-value"


def test_symlink_escape_and_malformed_values_refuse_without_value_in_message(
    tmp_path: Path,
) -> None:
    outside = tmp_path.parent / "outside-password"
    outside.write_text("local-test-value")
    link = tmp_path / "password"
    link.symlink_to(outside)
    with pytest.raises(CredentialFileError) as exc:
        read_credential(str(link))
    assert "local-test-value" not in str(exc.value)

    link.unlink()
    link.write_text(" padded ")
    with pytest.raises(CredentialFileError) as malformed:
        read_credential(str(link))
    assert "padded" not in str(malformed.value)
