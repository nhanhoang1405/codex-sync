from __future__ import annotations

import sqlite3
from pathlib import Path

from .models import SCHEMA_VERSION, SyncState


class StateDatabase:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path = path
        self.connection = sqlite3.connect(path)
        self.connection.row_factory = sqlite3.Row
        self._initialize()

    def _initialize(self) -> None:
        current = int(self.connection.execute("PRAGMA user_version").fetchone()[0])
        if current not in (0, SCHEMA_VERSION):
            raise ValueError(f"unsupported local state schema: {current}")
        self.connection.execute(
            """
            CREATE TABLE IF NOT EXISTS resource_state (
                locator TEXT PRIMARY KEY,
                resource_id TEXT NOT NULL,
                last_remote_version TEXT,
                local_hash TEXT,
                remote_hash TEXT,
                updated_at INTEGER NOT NULL DEFAULT (unixepoch())
            )
            """
        )
        self.connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        self.connection.commit()

    def get(self, locator: str) -> SyncState | None:
        row = self.connection.execute(
            "SELECT locator, resource_id, last_remote_version, local_hash, remote_hash "
            "FROM resource_state WHERE locator = ?",
            (locator,),
        ).fetchone()
        if row is None:
            return None
        return SyncState(
            locator=row["locator"],
            resource_id=row["resource_id"],
            last_remote_version=row["last_remote_version"],
            local_hash=row["local_hash"],
            remote_hash=row["remote_hash"],
        )

    def set(
        self,
        locator: str,
        resource_id: str,
        remote_version: str | None,
        local_hash: str | None,
        remote_hash: str | None,
    ) -> None:
        self.connection.execute(
            """
            INSERT INTO resource_state (
                locator, resource_id, last_remote_version, local_hash, remote_hash, updated_at
            ) VALUES (?, ?, ?, ?, ?, unixepoch())
            ON CONFLICT(locator) DO UPDATE SET
                resource_id = excluded.resource_id,
                last_remote_version = excluded.last_remote_version,
                local_hash = excluded.local_hash,
                remote_hash = excluded.remote_hash,
                updated_at = unixepoch()
            """,
            (locator, resource_id, remote_version, local_hash, remote_hash),
        )
        self.connection.commit()

    def delete(self, locator: str) -> None:
        self.connection.execute("DELETE FROM resource_state WHERE locator = ?", (locator,))
        self.connection.commit()

    def schema_version(self) -> int:
        return int(self.connection.execute("PRAGMA user_version").fetchone()[0])

    def close(self) -> None:
        self.connection.close()

    def __enter__(self) -> StateDatabase:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()
