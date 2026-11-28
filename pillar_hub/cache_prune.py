"""Hub-local removal API for the upstream intel cache.

``pillar.intel.cache.IntelCache`` can add and refresh indicators but has **no
delete path** today. That matters for a hub: a takedown, a false positive or a
repeatedly-seen URL that finally goes offline all have to *leave* the bundle, and
without a delete the row stays in the cache forever and every rebuild keeps
shipping it (spec §4.2 **[verify]**: "removals must propagate").

**This module is a stopgap.** The real API --

    IntelCache.delete_older_than(source, ts) -> int
    IntelCache.delete_values(values, *, itype=None, source=None) -> int

-- belongs in ``pillar/intel/cache.py``, which is the Pillar client agent's file
(H4). The hub must never edit ``pillar/`` (see ``docs/CONTRACT.md`` §0), so the
functions live here instead: they take an ``IntelCache`` and run SQL against the
connection it already holds. When H4 lands the methods upstream, callers should
switch to the methods and this module can shrink to a compatibility shim.

Implementation notes:

* the connection is reached through ``cache._conn``. That attribute is private to
  the upstream class and there is no public accessor, so it is the only way in
  without editing ``pillar/``. The reach-in is confined to :func:`connection`.
* every statement is parameterized. The only string interpolated into SQL is the
  table name, which is a module constant.
* values are matched verbatim. The feed clients lowercase hashes when they parse
  them, so pass values the way they were stored; a miss means "not in the cache",
  never "deleted the wrong row".
* each function commits once per call, so the cache stays consistent for the
  builder and for any concurrent reader (SQLite serializes the writes).
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:  # pragma: no cover - typing only, keeps this module importable
    from pillar_hub._vendor.intel.cache import IntelCache

#: The only table this module writes to.
INDICATORS_TABLE = "indicators"

#: SQLite's default ``SQLITE_MAX_VARIABLE_NUMBER`` was 999 for years; stay well
#: under it so a large delete batch cannot fail on an older SQLite.
_CHUNK_SIZE = 500


class CachePruneError(RuntimeError):
    """The cache could not be pruned (e.g. its internal layout changed)."""


def connection(cache: IntelCache) -> sqlite3.Connection:
    """Return the live SQLite connection the cache owns.

    Raises:
        CachePruneError: the cache no longer exposes a ``_conn`` attribute, i.e.
            the upstream class changed and this stopgap needs revisiting.
    """
    conn = getattr(cache, "_conn", None)
    if not isinstance(conn, sqlite3.Connection):
        raise CachePruneError(
            "IntelCache no longer exposes a sqlite3 _conn; "
            "use the upstream delete API instead of pillar_hub.cache_prune"
        )
    return cast(sqlite3.Connection, conn)


def delete_older_than(cache: IntelCache, source: str | None, cutoff_ts: int) -> int:
    """Delete indicator rows whose ``last_seen`` is older than ``cutoff_ts``.

    Age is measured from ``last_seen``, which every feed refresh bumps, so an
    indicator that is still being reported upstream is never expired just
    because it was first seen long ago.

    Args:
        cache: The hub's ``IntelCache``.
        source: Restrict the delete to one feed (``malwarebazaar``, ``otx``,
            ``urlhaus``, ...); ``None`` prunes every source.
        cutoff_ts: Unix timestamp (seconds). Rows with ``last_seen < cutoff_ts``
            are removed.

    Returns:
        Number of indicator rows deleted.
    """
    sql = f"DELETE FROM {INDICATORS_TABLE} WHERE last_seen < ?"
    params: list[object] = [int(cutoff_ts)]
    if source is not None:
        sql = f"DELETE FROM {INDICATORS_TABLE} WHERE source = ? AND last_seen < ?"
        params = [source, int(cutoff_ts)]

    conn = connection(cache)
    cursor = conn.execute(sql, params)
    deleted = max(0, int(cursor.rowcount))
    conn.commit()
    return deleted


def prune_older_than(cache: IntelCache, source: str | None, cutoff_ts: int) -> int:
    """Alias for :func:`delete_older_than`, named after the spec's wording."""
    return delete_older_than(cache, source, cutoff_ts)


def delete_values(
    cache: IntelCache,
    values: Iterable[str],
    *,
    itype: str | None = None,
    source: str | None = None,
) -> int:
    """Delete specific indicator values, optionally narrowed by type and source.

    Args:
        cache: The hub's ``IntelCache``.
        values: Values to remove, matched exactly as stored. Duplicates and
            empty strings are ignored.
        itype: Restrict to one indicator type (``sha256``, ``ipv4``, ...).
        source: Restrict to one feed.

    Returns:
        Number of indicator rows deleted.
    """
    unique = [value for value in dict.fromkeys(values) if value]
    if not unique:
        return 0

    conn = connection(cache)
    deleted = 0
    for start in range(0, len(unique), _CHUNK_SIZE):
        chunk = unique[start : start + _CHUNK_SIZE]
        placeholders = ",".join("?" * len(chunk))
        sql = f"DELETE FROM {INDICATORS_TABLE} WHERE value IN ({placeholders})"
        params: list[object] = list(chunk)
        if itype is not None:
            sql += " AND itype = ?"
            params.append(itype)
        if source is not None:
            sql += " AND source = ?"
            params.append(source)
        cursor = conn.execute(sql, params)
        deleted += max(0, int(cursor.rowcount))
    conn.commit()
    return deleted
