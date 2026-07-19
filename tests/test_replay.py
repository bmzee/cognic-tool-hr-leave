from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path
from typing import Any, cast

import pytest

from cognic_tool_hr_leave.replay import PersistedJtiStore


async def test_jti_survives_store_reconstruction(tmp_path: Path) -> None:
    path = tmp_path / "jti.sqlite3"
    assert await PersistedJtiStore(path).claim("jti-1", exp=200, now=100) is True
    assert await PersistedJtiStore(path).claim("jti-1", exp=200, now=101) is False


async def test_concurrent_claim_has_exactly_one_winner(tmp_path: Path) -> None:
    path = tmp_path / "jti.sqlite3"
    stores = [PersistedJtiStore(path), PersistedJtiStore(path)]
    results = await asyncio.gather(*(store.claim("jti-race", exp=200, now=100) for store in stores))
    assert sorted(results) == [False, True]


async def test_expired_jti_can_be_reclaimed(tmp_path: Path) -> None:
    store = PersistedJtiStore(tmp_path / "jti.sqlite3")
    assert await store.claim("jti-1", exp=101, now=100) is True
    assert await store.claim("jti-1", exp=250, now=101) is True


def test_claim_sync_closes_its_sqlite_connection(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    real_connect = sqlite3.connect
    closed: list[bool] = []

    class ConnectionSpy:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self._connection = real_connect(*args, **kwargs)

        def __enter__(self) -> ConnectionSpy:
            return self

        def __exit__(self, *args: object) -> bool:
            return bool(self._connection.__exit__(*args))

        def execute(self, *args: Any, **kwargs: Any) -> sqlite3.Cursor:
            return cast(sqlite3.Cursor, self._connection.execute(*args, **kwargs))

        def close(self) -> None:
            closed.append(True)
            self._connection.close()

    monkeypatch.setattr(sqlite3, "connect", ConnectionSpy)

    claimed = PersistedJtiStore(tmp_path / "jti.sqlite3")._claim_sync("jti-close", exp=200, now=100)

    assert claimed is True
    assert closed == [True]
