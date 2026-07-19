from __future__ import annotations

import hashlib
import logging
import os
import time
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any, Final, Literal

from .action_context import (
    ACTION_CONTEXT_ARGUMENT,
    ActionContextRefusal,
    canonical_bytes,
    verify_action_context,
)
from .config import Config
from .oracle import execute_leave
from .replay import PersistedJtiStore

logger = logging.getLogger(__name__)

RefusalReason = Literal[
    "employee_identifier_forbidden",
    "action_context_missing_or_invalid",
    "action_context_replayed",
    "action_context_args_mismatch",
]

_EXPECTED_AUD: Final[str] = "cognic-tool-hr-leave/apply_leave"
_PUBLIC_KEYS_ENV: Final[str] = "COGNIC_ACTION_CONTEXT_PUBLIC_KEYS"
_BUSINESS_FIELDS: Final[frozenset[str]] = frozenset(
    {"start_date", "end_date", "leave_type", "reason"}
)
_REQUIRED_BUSINESS_FIELDS: Final[frozenset[str]] = frozenset(
    {"start_date", "end_date", "leave_type"}
)
_IDENTITY_KEYS: Final[frozenset[str]] = frozenset(
    {"requested_for", "subject", "sub", "user_id", "actor_id"}
)


def _refusal(reason: RefusalReason, message: str) -> dict[str, Any]:
    return {"ok": False, "reason": reason, "message": message}


def _is_employee_identifier_key(key: str) -> bool:
    normalized = key.lower()
    compact = "".join(character for character in normalized if character.isalnum())
    return "employee" in compact or normalized in _IDENTITY_KEYS


def load_public_keys() -> list[bytes] | None:
    paths = [
        value.strip() for value in os.environ.get(_PUBLIC_KEYS_ENV, "").split(",") if value.strip()
    ]
    if not paths:
        return None
    keys: list[bytes] = []
    for path in paths:
        try:
            key = Path(path).read_bytes()
        except OSError:
            logger.info("hr_leave.action_context_key_unreadable")
            return None
        if not key.strip():
            logger.info("hr_leave.action_context_key_empty")
            return None
        keys.append(key)
    return keys


class ApplyLeaveService:
    def __init__(
        self,
        *,
        public_keys_loader: Callable[[], Sequence[bytes] | None],
        replay_store: PersistedJtiStore,
        execute: Callable[..., Awaitable[dict[str, Any]]],
        clock: Callable[[], int] = lambda: int(time.time()),
        cfg: Config | None = None,
    ) -> None:
        self._load_public_keys = public_keys_loader
        self._replay = replay_store
        self._execute = execute
        self._clock = clock
        self._cfg = cfg

    async def run(self, *, arguments: dict[str, Any]) -> dict[str, Any]:
        for key in arguments:
            if _is_employee_identifier_key(key):
                return _refusal(
                    "employee_identifier_forbidden",
                    "employee identity is derived from the authenticated subject and cannot be supplied",
                )

        token = arguments.get(ACTION_CONTEXT_ARGUMENT)
        business_arguments = {
            key: value for key, value in arguments.items() if key != ACTION_CONTEXT_ARGUMENT
        }
        if (
            not isinstance(token, str)
            or not token
            or not _REQUIRED_BUSINESS_FIELDS.issubset(business_arguments)
            or not set(business_arguments).issubset(_BUSINESS_FIELDS)
        ):
            return _refusal(
                "action_context_missing_or_invalid",
                "a kernel-signed action context and the declared business fields are required",
            )

        keys = self._load_public_keys()
        if not keys:
            return _refusal(
                "action_context_missing_or_invalid",
                "action-context verification keys are not configured",
            )
        now = self._clock()
        try:
            claims = verify_action_context(
                token=token,
                public_keys_pem=keys,
                expected_aud=_EXPECTED_AUD,
                now=now,
            )
        except ActionContextRefusal as exc:
            logger.info(
                "hr_leave.action_context_refused",
                extra={"internal_reason": exc.reason},
            )
            return _refusal(
                "action_context_missing_or_invalid",
                "the action-context token did not verify",
            )

        digest = hashlib.sha256(canonical_bytes(business_arguments)).hexdigest()
        if digest != claims.args_sha256:
            return _refusal(
                "action_context_args_mismatch",
                "the call arguments differ from the approved arguments",
            )
        if not await self._replay.claim(claims.jti, exp=claims.exp, now=now):
            return _refusal(
                "action_context_replayed",
                "this action-context token was already used",
            )

        kwargs: dict[str, Any] = {"claims": claims, "arguments": business_arguments}
        if self._cfg is not None:
            kwargs["cfg"] = self._cfg
        return await self._execute(**kwargs)


def build_service(cfg: Config) -> ApplyLeaveService:
    return ApplyLeaveService(
        public_keys_loader=load_public_keys,
        replay_store=PersistedJtiStore(cfg.replay_db_path),
        execute=execute_leave,
        cfg=cfg,
    )
