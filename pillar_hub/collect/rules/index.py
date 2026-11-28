"""Write the shipped metadata files: ``INDEX.json`` (HC-3) and ``NOTICE.txt``.

``INDEX.json`` is the client's only source of tier/licence/attribution, so its
shape is fixed by HC-3 and is emitted exactly as specified — no extra keys, no
reordering. ``NOTICE.txt`` carries the same facts as prose so a human auditing a
bundle does not have to read JSON.

**Determinism.** ``generated_at`` is the one value in the output that is not a
function of the input. Re-running the collector on unchanged upstream bytes must
still produce identical files (otherwise every collect dirties the tree and the
builder produces a different tar for identical rules). So the timestamp is
**reused from the existing index when the content fingerprint is unchanged**, and
only advanced when something actually changed. The fingerprint is computed over
the index *minus* ``generated_at``, so no sidecar file is needed — and no extra
file is added to the tree, because the client's extractor only accepts the
``yara-rules/``-relative member set from HC-2.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Final

from pillar_hub.collect.rules.compile_check import CompiledFile
from pillar_hub.collect.rules.sources import KIND_GIT, Source

#: The schema number HC-3 fixes. A client rejects anything else.
INDEX_SCHEMA: Final = 1

#: Member names inside the tarball's ``yara-rules/`` prefix (HC-2).
INDEX_NAME: Final = "INDEX.json"
NOTICE_NAME: Final = "NOTICE.txt"

#: Filename ``pillar-hub`` writes the index to, on disk in the rules tree.
INDEX_FILE: Final = INDEX_NAME
NOTICE_FILE: Final = NOTICE_NAME


class IndexError_(ValueError):
    """The index cannot be built or the existing one is unusable."""


def _rule_count(data: bytes) -> int:
    """Number of rules declared in a rule file.

    Recorded per file so a client can report "this file carries N rules" without
    compiling. Computed from the same regex the compile check uses, so the two
    never disagree.
    """
    from pillar_hub.collect.rules.compile_check import rule_names

    return len(rule_names(data.decode("utf-8", errors="replace")))


def source_ref(source: Source) -> str:
    """The ``ref`` value recorded for a source.

    For a git source this is the pinned commit sha (HC-3's ``<40 hex commit sha>``).
    For a **release asset** there is no commit to record, so the release tag is
    used and the content pin is ``asset_sha256`` — which is in fact a stronger pin
    than a tag, because a tag can be moved while an asset hash cannot. This is a
    documented deviation from HC-3's literal wording; see
    ``docs/handoff-rules-v1.md``.
    """
    if source.kind == KIND_GIT:
        return str(source.ref)
    return str(source.tag)


def build_index(
    sources: tuple[Source, ...],
    compiled: tuple[CompiledFile, ...],
    *,
    generated_at: str,
    tiers: dict[str, str] | None = None,
) -> dict[str, object]:
    """Build the ``INDEX.json`` document (HC-3), sorted and canonical.

    Args:
        sources: Every source that contributed at least one file.
        compiled: The files that will ship.
        generated_at: ISO-8601 UTC timestamp ending in ``Z``.
        tiers: Optional ``{source_id: tier}`` overrides. A source with no override
            uses its ``default_tier``. Only the QA gate may downgrade a tier.

    Returns:
        The document as a dict, ready for :func:`dumps_index`.
    """
    tier_map = dict(tiers or {})
    by_source: dict[str, list[dict[str, object]]] = {}
    for item in compiled:
        by_source.setdefault(item.source_id, []).append(
            {
                "path": f"{item.source_id}/{item.path}",
                "sha256": hashlib.sha256(item.data).hexdigest(),
                "rule_count": _rule_count(item.data),
            }
        )

    entries: list[dict[str, object]] = []
    for source in sorted(sources, key=lambda item: item.id):
        files = by_source.get(source.id)
        if not files:
            # A source that contributed nothing is not recorded: an empty
            # "files" list would claim the source is part of the bundle.
            continue
        tier = tier_map.get(source.id, source.default_tier)
        if tier not in {"core", "extended"}:
            raise IndexError_(f"source {source.id!r}: tier {tier!r} is not core/extended")
        entries.append(
            {
                "id": source.id,
                "ref": source_ref(source),
                "license": source.license,
                "attribution": source.attribution,
                "tier": tier,
                "files": sorted(files, key=lambda entry: str(entry["path"])),
            }
        )

    if not entries:
        raise IndexError_("no source contributed any file; refusing to write an empty index")

    return {
        "index_schema": INDEX_SCHEMA,
        "generated_at": generated_at,
        "sources": sorted(entries, key=lambda entry: str(entry["id"])),
    }


def dumps_index(document: dict[str, object]) -> bytes:
    """Serialize an index deterministically: sorted keys, compact, UTF-8."""
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def content_fingerprint(document: dict[str, object]) -> str:
    """Hash everything in an index except ``generated_at``.

    Two runs that produce the same rules produce the same fingerprint, which is
    what lets :func:`resolve_generated_at` keep the timestamp stable.
    """
    without_timestamp = {key: value for key, value in document.items() if key != "generated_at"}
    canonical = json.dumps(
        without_timestamp, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def resolve_generated_at(
    document: dict[str, object],
    previous_raw: bytes | None,
    *,
    now: datetime | None = None,
) -> str:
    """Pick the ``generated_at`` for ``document``.

    If the previous index describes exactly the same content, its timestamp is
    kept so the output is byte-identical. Otherwise the current UTC time is
    stamped, truncated to seconds.
    """
    if previous_raw:
        try:
            previous = json.loads(previous_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            previous = None
        if isinstance(previous, dict):
            stamp = previous.get("generated_at")
            if (
                isinstance(stamp, str)
                and stamp.endswith("Z")
                and content_fingerprint(previous) == content_fingerprint(document)
            ):
                return stamp
    moment = now if now is not None else datetime.now(UTC)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def render_notice(sources: tuple[Source, ...], *, generated_at: str) -> str:
    """Render ``NOTICE.txt``: per source, id/repo/ref/licence/attribution.

    Plain text, stable ordering, no timestamps other than the one passed in — so
    the same inputs produce the same bytes.
    """
    lines: list[str] = [
        "Pillar YARA rule bundle — attribution notice",
        "=" * 46,
        "",
        "This bundle redistributes YARA rules from the sources listed below.",
        "Each rule file ships unmodified from its source repository; the licence",
        "and attribution of the originating source apply to it.",
        "",
        f"Index generated at: {generated_at}",
        "",
        "LICENSING IS NOT RESOLVED BY THIS FILE. Several sources are copyleft",
        "(GPL/LGPL) while Pillar itself is Apache-2.0; distribution of this bundle",
        "is subject to human legal review. See docs/security-model.md.",
        "",
    ]
    for source in sorted(sources, key=lambda item: item.id):
        lines.append(f"source: {source.id}")
        lines.append(f"  repo:        {source.repo}")
        lines.append(f"  ref:         {source_ref(source)}")
        lines.append(f"  pinned by:   {source.pin_description()}")
        lines.append(f"  license:     {source.license}")
        lines.append(f"  attribution: {source.attribution}")
        if source.note:
            lines.append(f"  note:        {source.note}")
        lines.append("")
    return "\n".join(lines)


def expand_tier_overrides(
    sources: tuple[Source, ...], overrides: dict[str, str] | None
) -> dict[str, str]:
    """Resolve ``{source_id: tier}`` for every source, validating the overrides.

    Raises:
        IndexError_: an override names an unknown source, or tries to *raise* a
            source to ``core`` from ``extended``. Only the QA gate downgrades.
    """
    resolved: dict[str, str] = {}
    known = {source.id: source for source in sources}
    for source_id, tier in (overrides or {}).items():
        source = known.get(source_id)
        if source is None:
            raise IndexError_(f"tier override names unknown source {source_id!r}")
        if tier not in {"core", "extended"}:
            raise IndexError_(f"source {source_id!r}: tier {tier!r} is not core/extended")
        if tier == "core" and source.default_tier != "core":
            raise IndexError_(
                f"source {source_id!r}: cannot promote to 'core'; a source is core only "
                "when declared so and it passes the benign-corpus gate with zero hits"
            )
        resolved[source_id] = tier
    return resolved


__all__ = [
    "INDEX_FILE",
    "INDEX_NAME",
    "INDEX_SCHEMA",
    "IndexError_",
    "NOTICE_FILE",
    "NOTICE_NAME",
    "build_index",
    "content_fingerprint",
    "dumps_index",
    "expand_tier_overrides",
    "render_notice",
    "resolve_generated_at",
    "source_ref",
]
