"""Collect every pinned source into the structured rules tree.

This is the entry point the CLI calls. It is deliberately a *file producer*, not a
tar producer: the tree it writes under ``rules_dir`` is exactly the layout HC-2
puts inside ``yara-rules.tar.zst``, so the builder can tar the same bytes it
compiled and QA can verify the same bytes a client will extract. One member set,
three consumers (H0 §2b D5).

```
<rules_dir>/INDEX.json
<rules_dir>/NOTICE.txt
<rules_dir>/<source_id>/<original relative path>.yar
```

The run is idempotent and deterministic:

* every list is sorted, and content comes from the pinned archives;
* ``INDEX.json`` keeps its previous ``generated_at`` when the content is
  unchanged (see :func:`pillar_hub.collect.rules.index.resolve_generated_at`), so
  a repeat collect does not perturb the tree;
* a source that fails to fetch, or that yields no compilable file, is recorded in
  the report and **does not abort the run** — but a run in which *every* source
  failed raises, so an empty tree can never quietly replace a good one.

Nothing a source contains is executed: archives are read as bytes and rules are
compiled by ``yara-python``.
"""

from __future__ import annotations

import json
import logging
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import httpx

from pillar_hub.collect.rules import index as index_module
from pillar_hub.collect.rules.compile_check import (
    CompiledFile,
    RejectedFile,
    compile_sources,
    duplicate_summary,
)
from pillar_hub.collect.rules.fetch import FetchedSource, FetchError, fetch_source
from pillar_hub.collect.rules.sources import Source, SourcesError, load_sources

log = logging.getLogger(__name__)

#: HTTP timeout for a rule archive download.
HTTP_TIMEOUT_SECONDS: Final = 300.0


@dataclass(frozen=True)
class SourceReport:
    """What happened to one source in one collect run."""

    id: str
    fetched: int
    kept: int
    rejected: int
    error: str | None = None
    #: ``(path, reason)`` for files dropped before compilation (glob/ext-vars).
    skipped: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class CollectReport:
    """The outcome of a collect run."""

    rules_dir: Path
    sources: tuple[SourceReport, ...] = ()
    rejected: tuple[RejectedFile, ...] = ()
    duplicate_rule_names: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = ()
    total_files: int = 0
    total_bytes: int = 0
    generated_at: str = ""
    #: True when ``yara-python`` was unavailable, so nothing was compiled. The
    #: caller must treat the tree as unverified.
    compile_unavailable: bool = False

    @property
    def ok(self) -> bool:
        """Whether the run produced a usable tree."""
        return self.total_files > 0 and not self.compile_unavailable

    def as_dict(self) -> dict[str, object]:
        """A JSON-serializable summary, for ``pillar-hub collect --only rules``."""
        return {
            "rules_dir": str(self.rules_dir),
            "sources": [
                {
                    "id": entry.id,
                    "fetched": entry.fetched,
                    "kept": entry.kept,
                    "rejected": entry.rejected,
                    **({"error": entry.error} if entry.error else {}),
                    **({"skipped": len(entry.skipped)} if entry.skipped else {}),
                }
                for entry in self.sources
            ],
            "total_files": self.total_files,
            "total_bytes": self.total_bytes,
            "generated_at": self.generated_at,
            "rejected": [
                {"source": item.source_id, "path": item.path, "reason": item.reason}
                for item in self.rejected
            ],
            "duplicate_rule_names": duplicate_summary(self.duplicate_rule_names),
            "compile_unavailable": self.compile_unavailable,
        }


class CollectError(RuntimeError):
    """The collect run could not produce a usable tree."""


def _write_tree(
    target_root: Path,
    compiled: tuple[CompiledFile, ...],
    index_bytes: bytes,
    notice_bytes: bytes,
) -> None:
    """Write the HC-2 tree into ``target_root`` and nothing else."""
    target_root.mkdir(parents=True, exist_ok=True)
    (target_root / index_module.INDEX_FILE).write_bytes(index_bytes)
    (target_root / index_module.NOTICE_FILE).write_bytes(notice_bytes)
    for item in compiled:
        destination = target_root / item.source_id / item.path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(item.data)


def _prune_stale_sources(target_root: Path, keep: set[str]) -> list[str]:
    """Remove source directories that contributed nothing this run.

    A source that stops contributing must not leave its old rules behind, or a
    withdrawn rule would keep shipping forever (the same defect class the client
    had to fix). Only *directories* that correspond to a rule source are removed,
    and only when they are not in ``keep``.
    """
    removed: list[str] = []
    for entry in sorted(target_root.iterdir()):
        if not entry.is_dir() or entry.is_symlink():
            continue
        if entry.name in keep:
            continue
        shutil.rmtree(entry)
        removed.append(entry.name)
    return removed


def collect_rules(
    *,
    rules_dir: Path,
    sources_path: Path | None = None,
    cache_dir: Path | None = None,
    http: httpx.Client | None = None,
    sources: tuple[Source, ...] | None = None,
    tier_overrides: dict[str, str] | None = None,
) -> CollectReport:
    """Fetch, filter, compile and lay out every pinned source.

    Args:
        rules_dir: The structured tree to (re)write. Replaced atomically.
        sources_path: ``sources.toml`` to load. Defaults to the shipped copy.
        cache_dir: Where verified archives are cached between runs.
        http: Injected client; tests supply a mock so no network is touched.
        sources: Pre-loaded sources, bypassing ``sources_path`` (tests).
        tier_overrides: ``{source_id: tier}``; only downgrades are permitted.

    Raises:
        CollectError: every source failed, the tree would be empty, or
            ``yara-python`` is unavailable (an uncompiled tree must never ship).
        SourcesError: ``sources.toml`` is invalid.
    """
    declared = sources if sources is not None else tuple(load_sources(sources_path))
    if not declared:
        raise SourcesError("no sources declared; refusing to collect nothing")

    client = http if http is not None else httpx.Client(
        timeout=HTTP_TIMEOUT_SECONDS, follow_redirects=True, trust_env=False
    )

    fetched: list[FetchedSource] = []
    reports: list[SourceReport] = []
    for source in declared:
        try:
            result = fetch_source(source, http=client, cache_dir=cache_dir)
        except FetchError as exc:
            log.error("source %s: fetch failed: %s", source.id, exc)
            reports.append(
                SourceReport(id=source.id, fetched=0, kept=0, rejected=0, error=str(exc))
            )
            continue
        fetched.append(result)
        reports.append(
            SourceReport(
                id=source.id,
                fetched=len(result.files),
                kept=len(result.files),
                rejected=0,
                skipped=result.skipped,
            )
        )

    if not fetched:
        raise CollectError(
            "every declared source failed to fetch; refusing to write an empty rules tree"
        )

    with tempfile.TemporaryDirectory(prefix="pillar-rules-compile-") as tmp:
        compile_report = compile_sources(tuple(fetched), work_dir=Path(tmp))

    if compile_report.unavailable:
        raise CollectError(
            "yara-python is not installed, so no rule could be compiled; an "
            "uncompiled rules tree must not be written"
        )

    rejected_by_source: dict[str, int] = {}
    for item in compile_report.rejected:
        rejected_by_source[item.source_id] = rejected_by_source.get(item.source_id, 0) + 1

    contributing = tuple(
        source
        for source in declared
        if any(item.source_id == source.id for item in compile_report.compiled)
    )
    if not contributing:
        reasons = "; ".join(
            f"{entry.id}: {entry.error}" for entry in reports if entry.error
        )
        raise CollectError(
            "no source produced a compilable rule file; refusing to write an empty "
            f"rules tree ({reasons or 'all files were rejected'})"
        )

    overrides = index_module.expand_tier_overrides(contributing, tier_overrides)

    previous_index_raw = _read_previous_index(rules_dir)
    draft = index_module.build_index(
        contributing, compile_report.compiled, generated_at="", tiers=overrides
    )
    generated_at = index_module.resolve_generated_at(draft, previous_index_raw)
    document = index_module.build_index(
        contributing, compile_report.compiled, generated_at=generated_at, tiers=overrides
    )
    index_bytes = index_module.dumps_index(document)
    notice_bytes = index_module.render_notice(
        contributing, generated_at=generated_at
    ).encode("utf-8")

    total_bytes = sum(len(item.data) for item in compile_report.compiled)

    target = Path(rules_dir)
    target.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".rules-staging-", dir=str(target.parent)))
    try:
        _write_tree(staging, compile_report.compiled, index_bytes, notice_bytes)
        keep = {source.id for source in contributing}
        removed = _prune_stale_sources(staging, keep)
        if removed:
            log.info("removed sources that contributed nothing: %s", ", ".join(removed))
        _swap_directories(staging, target)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise

    final_reports = tuple(
        SourceReport(
            id=entry.id,
            fetched=entry.fetched,
            kept=entry.kept - rejected_by_source.get(entry.id, 0),
            rejected=rejected_by_source.get(entry.id, 0),
            error=entry.error,
            skipped=entry.skipped,
        )
        for entry in reports
    )

    log.info(
        "rules collected: %d files from %d sources, %d rejected",
        len(compile_report.compiled),
        len(contributing),
        len(compile_report.rejected),
    )
    for line in duplicate_summary(compile_report.duplicate_rule_names):
        log.warning("duplicate rule name: %s", line)

    return CollectReport(
        rules_dir=target,
        sources=final_reports,
        rejected=compile_report.rejected,
        duplicate_rule_names=compile_report.duplicate_rule_names,
        total_files=len(compile_report.compiled),
        total_bytes=total_bytes,
        generated_at=generated_at,
    )


def _read_previous_index(rules_dir: Path) -> bytes | None:
    """Read the index currently in the tree, if there is one."""
    candidate = Path(rules_dir) / index_module.INDEX_FILE
    try:
        return candidate.read_bytes() if candidate.is_file() else None
    except OSError:  # pragma: no cover - racing delete
        return None


def _swap_directories(staging: Path, target: Path) -> None:
    """Replace ``target`` with ``staging`` atomically-ish.

    A reader never sees a half-written tree: the old directory is moved aside
    first, the new one is moved into place, then the old one is removed. If the
    second move fails the old tree is restored, so a failed run leaves the
    previous state intact rather than nothing.
    """
    backup = target.with_name(target.name + ".old")
    if backup.exists():
        shutil.rmtree(backup, ignore_errors=True)
    if target.exists():
        target.rename(backup)
    try:
        staging.rename(target)
    except BaseException:
        if backup.exists() and not target.exists():
            backup.rename(target)
        raise
    shutil.rmtree(backup, ignore_errors=True)


def load_index(rules_dir: Path) -> dict[str, object] | None:
    """Read ``INDEX.json`` from a rules tree, or ``None`` when absent.

    Used by the builder and QA to confirm the tree is structured. A malformed
    index raises, because shipping rules whose tier/licence data is unreadable is
    worse than failing the build.
    """
    candidate = Path(rules_dir) / index_module.INDEX_FILE
    if not candidate.is_file():
        return None
    try:
        document = json.loads(candidate.read_bytes().decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CollectError(f"rules index {candidate} is not valid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise CollectError(f"rules index {candidate} is not a JSON object")
    return document


__all__ = [
    "CollectError",
    "CollectReport",
    "HTTP_TIMEOUT_SECONDS",
    "SourceReport",
    "collect_rules",
    "load_index",
]
