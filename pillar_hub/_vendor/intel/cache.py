"""Intel cache: SQLite-backed store of threat intel indicators.

Stores hashes (MalwareBazaar) and IOCs (OTX) with source metadata and first/last
seen timestamps. Provides fast exact-set lookups for the scanner.
"""

from __future__ import annotations

import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS indicators (
    value TEXT NOT NULL,
    itype TEXT NOT NULL,          -- sha256 | sha1 | md5 | ipv4 | domain | hostname | url
    source TEXT NOT NULL,         -- malwarebazaar | otx
    source_ref TEXT,              -- pulse id / sample id
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    PRIMARY KEY (value, itype, source)
);
CREATE INDEX IF NOT EXISTS idx_indicators_itype_value ON indicators (itype, value);
CREATE TABLE IF NOT EXISTS sync_state (
    feed TEXT PRIMARY KEY,
    last_sync INTEGER NOT NULL,
    items INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS feed_files (
    feed TEXT PRIMARY KEY,        -- yaraify_rules | urlhaus_clamav | ...
    path TEXT NOT NULL,           -- where the artifact was written
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    items INTEGER NOT NULL,       -- rules / signatures / lines
    fetched_at INTEGER NOT NULL
);
"""


@dataclass(frozen=True)
class Indicator:
    value: str
    itype: str
    source: str
    source_ref: str | None = None


class IntelCache:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path)
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    # --- writes ---

    def upsert_many(self, indicators: list[Indicator]) -> int:
        """Insert or refresh indicators; returns number of rows written."""
        now = int(time.time())
        rows = [
            (i.value, i.itype, i.source, i.source_ref, now, now) for i in indicators
        ]
        before = self._conn.total_changes
        self._conn.executemany(
            """
            INSERT INTO indicators (value, itype, source, source_ref, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(value, itype, source) DO UPDATE SET last_seen = excluded.last_seen
            """,
            rows,
        )
        self._conn.commit()
        return self._conn.total_changes - before

    def mark_synced(self, feed: str, items: int) -> None:
        now = int(time.time())
        self._conn.execute(
            """
            INSERT INTO sync_state (feed, last_sync, items) VALUES (?, ?, ?)
            ON CONFLICT(feed) DO UPDATE SET last_sync = excluded.last_sync, items = excluded.items
            """,
            (feed, now, items),
        )
        self._conn.commit()

    # --- removals ---
    #
    # The cache was append-only, which meant a takedown could never reach a
    # client: an indicator the hub withdrew stayed in every local database
    # forever. A false positive (a legitimate file flagged as malware) has to be
    # retractable, so these exist.

    def delete_values(self, values: list[tuple[str, str, str]]) -> int:
        """Delete specific ``(value, itype, source)`` rows; returns rows removed.

        Deleting by the full key (rather than by value alone) means a takedown
        from one feed cannot drop the same hash another feed still reports.
        """
        if not values:
            return 0
        before = self._conn.total_changes
        self._conn.executemany(
            "DELETE FROM indicators WHERE value = ? AND itype = ? AND source = ?",
            [(v.lower(), itype, source) for v, itype, source in values],
        )
        self._conn.commit()
        return self._conn.total_changes - before

    def delete_older_than(self, source: str, ts: int) -> int:
        """Delete every indicator from *source* not seen since *ts*.

        Used after a snapshot import: rows the new snapshot did not mention are
        stale for that source and have been withdrawn upstream.
        """
        before = self._conn.total_changes
        self._conn.execute(
            "DELETE FROM indicators WHERE source = ? AND last_seen < ?",
            (source, int(ts)),
        )
        self._conn.commit()
        return self._conn.total_changes - before

    def delete_source(self, source: str) -> int:
        """Delete every indicator from *source*; returns rows removed."""
        before = self._conn.total_changes
        self._conn.execute("DELETE FROM indicators WHERE source = ?", (source,))
        self._conn.commit()
        return self._conn.total_changes - before

    def values_for_source(self, source: str) -> set[tuple[str, str]]:
        """Every ``(value, itype)`` cached for *source*.

        Used to compute exact withdrawals: the set a new snapshot carries is
        subtracted from this, and the difference is deleted. Comparing value
        sets is deterministic, unlike comparing timestamps, which fails when
        two syncs land in the same clock second.
        """
        rows = self._conn.execute(
            "SELECT value, itype FROM indicators WHERE source = ?", (source,)
        ).fetchall()
        return {(str(value), str(itype)) for value, itype in rows}

    def delete_values_for_source(self, source: str, values: list[tuple[str, str]]) -> int:
        """Delete specific ``(value, itype)`` pairs belonging to *source*."""
        if not values:
            return 0
        before = self._conn.total_changes
        self._conn.executemany(
            "DELETE FROM indicators WHERE source = ? AND value = ? AND itype = ?",
            [(source, value, itype) for value, itype in values],
        )
        self._conn.commit()
        return self._conn.total_changes - before

    def record_feed_file(
        self, feed: str, path: str, sha256: str, size: int, items: int
    ) -> None:
        """Record a downloaded artifact (YARA pack, ClamAV DB, ...)."""
        now = int(time.time())
        self._conn.execute(
            """
            INSERT INTO feed_files (feed, path, sha256, size, items, fetched_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(feed) DO UPDATE SET
                path = excluded.path, sha256 = excluded.sha256, size = excluded.size,
                items = excluded.items, fetched_at = excluded.fetched_at
            """,
            (feed, path, sha256, size, items, now),
        )
        self._conn.commit()
        self.mark_synced(feed, items)

    def feed_file(self, feed: str) -> dict[str, object] | None:
        cur = self._conn.execute(
            "SELECT feed, path, sha256, size, items, fetched_at FROM feed_files WHERE feed = ?",
            (feed,),
        )
        row = cur.fetchone()
        if row is None:
            return None
        return {
            "feed": str(row[0]),
            "path": str(row[1]),
            "sha256": str(row[2]),
            "size": int(row[3]),
            "items": int(row[4]),
            "fetched_at": int(row[5]),
        }

    # --- reads ---

    def lookup_hash(self, value: str) -> Indicator | None:
        cur = self._conn.execute(
            "SELECT value, itype, source, source_ref FROM indicators WHERE value = ? LIMIT 1",
            (value.lower(),),
        )
        row = cur.fetchone()
        if row is None:
            return None
        return Indicator(value=row[0], itype=row[1], source=row[2], source_ref=row[3])

    def hash_values(self, itype: str = "sha256") -> set[str]:
        cur = self._conn.execute("SELECT value FROM indicators WHERE itype = ?", (itype,))
        return {row[0] for row in cur.fetchall()}

    def counts_by_source(self) -> dict[str, int]:
        cur = self._conn.execute(
            "SELECT source, COUNT(*) FROM indicators GROUP BY source"
        )
        return {row[0]: row[1] for row in cur.fetchall()}

    def sync_state(self) -> dict[str, tuple[int, int]]:
        cur = self._conn.execute("SELECT feed, last_sync, items FROM sync_state")
        return {row[0]: (row[1], row[2]) for row in cur.fetchall()}
