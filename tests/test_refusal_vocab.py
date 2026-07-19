from __future__ import annotations

from typing import get_args

from cognic_tool_hr_leave.apply_leave import RefusalReason
from cognic_tool_hr_leave.oracle import OracleRefusalReason


def test_refusal_vocabularies_are_closed_and_complete() -> None:
    assert set(get_args(RefusalReason)) == {
        "employee_identifier_forbidden",
        "action_context_missing_or_invalid",
        "action_context_replayed",
        "action_context_args_mismatch",
    }
    assert set(get_args(OracleRefusalReason)) == {
        "action_arguments_invalid",
        "subject_not_an_employee",
        "action_identity_stamp_failed",
        "action_execution_failed",
    }
