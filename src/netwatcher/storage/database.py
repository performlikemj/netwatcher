"""SQLite database connection manager with async support."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import aiosqlite

from .migrations import MIGRATIONS, SCHEMA_VERSION

logger = logging.getLogger(__name__)


class Database:
    """Async SQLite database manager.

    Handles connection lifecycle, schema migrations, and provides
    convenience methods for common query patterns.
    """

    def __init__(self, db_path: str | Path = "~/.netwatcher/netwatcher.db"):
        self.db_path = Path(db_path).expanduser()
        self._conn: aiosqlite.Connection | None = None

    async def initialize(self) -> None:
        """Initialize database connection and run migrations."""
        # Ensure directory exists
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self._conn = await aiosqlite.connect(self.db_path)
        self._conn.row_factory = aiosqlite.Row

        # Enable foreign keys and WAL mode for better performance
        await self._conn.execute("PRAGMA foreign_keys = ON")
        await self._conn.execute("PRAGMA journal_mode = WAL")

        await self._run_migrations()
        logger.info(f"Database initialized at {self.db_path}")

    async def close(self) -> None:
        """Close database connection."""
        if self._conn:
            await self._conn.close()
            self._conn = None
            logger.info("Database connection closed")

    async def _run_migrations(self) -> None:
        """Run pending schema migrations."""
        # Get current schema version
        await self._conn.execute("""
            CREATE TABLE IF NOT EXISTS schema_version (
                version INTEGER PRIMARY KEY
            )
        """)

        cursor = await self._conn.execute("SELECT MAX(version) FROM schema_version")
        row = await cursor.fetchone()
        current_version = row[0] if row[0] is not None else 0

        # Run pending migrations
        for version, migration_sql in MIGRATIONS.items():
            if version > current_version:
                logger.info(f"Running migration {version}")
                await self._conn.executescript(migration_sql)
                await self._conn.execute(
                    "INSERT INTO schema_version (version) VALUES (?)",
                    (version,)
                )
                await self._conn.commit()

        logger.info(f"Database at schema version {SCHEMA_VERSION}")

    async def execute(self, query: str, params: tuple = ()) -> aiosqlite.Cursor:
        """Execute a query and return cursor."""
        return await self._conn.execute(query, params)

    async def executemany(self, query: str, params_list: list[tuple]) -> None:
        """Execute a query with multiple parameter sets."""
        await self._conn.executemany(query, params_list)

    async def commit(self) -> None:
        """Commit current transaction."""
        await self._conn.commit()

    async def fetch_one(self, query: str, params: tuple = ()) -> dict[str, Any] | None:
        """Execute query and fetch single row as dict."""
        cursor = await self._conn.execute(query, params)
        row = await cursor.fetchone()
        if row is None:
            return None
        return dict(row)

    async def fetch_all(self, query: str, params: tuple = ()) -> list[dict[str, Any]]:
        """Execute query and fetch all rows as list of dicts."""
        cursor = await self._conn.execute(query, params)
        rows = await cursor.fetchall()
        return [dict(row) for row in rows]

    async def insert(self, table: str, data: dict[str, Any]) -> int:
        """Insert row and return last row id."""
        columns = ", ".join(data.keys())
        placeholders = ", ".join("?" * len(data))
        query = f"INSERT INTO {table} ({columns}) VALUES ({placeholders})"
        cursor = await self._conn.execute(query, tuple(data.values()))
        await self._conn.commit()
        return cursor.lastrowid

    async def update(
        self,
        table: str,
        data: dict[str, Any],
        where: str,
        where_params: tuple
    ) -> int:
        """Update rows and return affected count."""
        set_clause = ", ".join(f"{k} = ?" for k in data.keys())
        query = f"UPDATE {table} SET {set_clause} WHERE {where}"
        params = tuple(data.values()) + where_params
        cursor = await self._conn.execute(query, params)
        await self._conn.commit()
        return cursor.rowcount
