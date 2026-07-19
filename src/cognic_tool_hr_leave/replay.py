from __future__ import annotations

import asyncio
import sqlite3
from contextlib import closing
from pathlib import Path


class PersistedJtiStore:
    """Atomic, process-independent JTI claims in a persisted SQLite table."""

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)

    async def claim(self, jti: str, *, exp: int, now: int) -> bool:
        return await asyncio.to_thread(self._claim_sync, jti, exp=exp, now=now)

    def _claim_sync(self, jti: str, *, exp: int, now: int) -> bool:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self._path, timeout=10, isolation_level=None)) as connection:
            connection.execute("PRAGMA busy_timeout = 10000")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS action_context_jti ("
                "jti TEXT PRIMARY KEY, exp INTEGER NOT NULL, claimed_at INTEGER NOT NULL)"
            )
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute("DELETE FROM action_context_jti WHERE exp <= ?", (now,))
                cursor = connection.execute(
                    "INSERT OR IGNORE INTO action_context_jti (jti, exp, claimed_at) VALUES (?, ?, ?)",
                    (jti, exp, now),
                )
                connection.execute("COMMIT")
            except Exception:
                connection.execute("ROLLBACK")
                raise
        return cursor.rowcount == 1
