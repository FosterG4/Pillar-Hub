"""Hub-side collectors.

One subpackage per *kind* of collection. Today there is exactly one: ``rules``,
which fetches pinned public YARA rule repositories and lays them out in the
structured tree the builder ships (``docs/collector-audit.md`` records why the
upstream YARAify pack is being replaced rather than extended).

The feed collectors stay where they are, in :mod:`pillar_hub.collector`; this
package is for collection that produces *files* rather than cache rows.
"""

from __future__ import annotations

__all__: list[str] = []
