"""Scan pipeline: path filter → hash lookup → YARA → heuristics → verdict.

Verdict policy (P0-4)
---------------------
A ``malicious`` verdict is not cosmetic: in ``active`` mode it triggers
auto-quarantine, so one over-eager rule would delete a customer's file.  The
evidence is therefore split into *strong* (signature) evidence and *heuristic*
evidence:

* a threat-intel hash match or a YARA match is **strong** -- either one yields
  :attr:`Verdict.MALICIOUS` on its own;
* heuristic hits are **never strong on their own**.  They must come from at
  least :data:`MIN_INDEPENDENT_HIGH_SIGNALS` *distinct* rules before a file is
  called malicious, and a hit whose ``kind`` is not ``injection`` (a
  configuration rewrite or a behaviour such as a crontab) never counts as one
  of them -- those are reported as ``suspicious`` for a human to review;
* a single ``high`` hit is at most :attr:`Verdict.SUSPICIOUS`.  A benign Google
  Tag Manager iframe used to be enough to quarantine a file;
* a ``.htaccess`` finding is **never** escalated to malicious by heuristics
  alone: a hijacked ``.htaccess`` and a domain-migration rewrite rule can look
  alike, and removing the file takes the whole site down.  Those findings stay
  ``suspicious`` for operator review unless a signature (hash/YARA) also
  matches.

The walker (P1-2)
-----------------
:func:`_walk` enumerates the tree iteratively (deep trees must not hit the
recursion limit) and never follows symbolic links:

* a symlinked directory is never descended into, so a self-referential link or
  a link into another cPanel account cannot loop the scanner or read files
  outside the scan root;
* a symlinked file is skipped unless ``follow_symlinks=True`` is requested, and
  even then it is only reported when its target resolves *inside* the root;
* every ``(st_dev, st_ino)`` is visited at most once, so loops formed by bind
  mounts or hardlinked directories terminate too;
* directories are opened with ``O_NOFOLLOW`` where the platform offers it, and
  entries are re-checked with ``lstat``, so a directory swapped for a symlink
  between listing and descending is refused instead of followed.  Windows has
  neither flag: entry types are re-checked with ``lstat`` and reparse points
  (junctions are reparse points but not symlinks) are treated as links.  No
  error from the filesystem ever propagates out of the walker.
"""

from __future__ import annotations

import os
import stat
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Protocol

from pillar_hub._vendor.intel.cache import IntelCache
from pillar_hub._vendor.logging_setup import get_logger
from pillar_hub._vendor.scanner import heuristics as heuristics_module
from pillar_hub._vendor.scanner.hashes import HashLookup
from pillar_hub._vendor.scanner.heuristics import HeuristicHit, HeuristicReport
from pillar_hub._vendor.scanner.heuristics import scan_file as heuristic_scan_file
from pillar_hub._vendor.scanner.yara_engine import YaraEngine

log = get_logger(__name__)

#: Suffix-matched web files.  This is deliberately broader than PHP proper:
#: attackers reach the PHP handler through ``.php5``/``.phar``/``.pht`` (and a
#: hostile ``.htaccess`` can map ``.ico`` to it), so those files must be walked
#: and scanned instead of skipped.  ``.ini`` covers per-directory ``.user.ini``.
#:
#: ``.htaccess``/``.user.ini`` are listed here as well even though
#: :data:`CONFIG_FILENAMES` is what actually matches them (``pathlib`` gives
#: ``.htaccess`` no suffix at all): other modules use this set as their accepted
#: pattern list, and it is the documented "what the scanner covers" constant.
WEB_EXTENSIONS: set[str] = {
    # PHP and every extension PHP will execute behind a handler
    ".php", ".php3", ".php4", ".php5", ".php7", ".php8",
    ".phtml", ".pht", ".phar", ".inc",
    # Markup / client side
    ".js", ".mjs", ".cjs", ".html", ".htm", ".xhtml", ".shtml", ".svg", ".css",
    # A hostile handler mapping makes these executable
    ".ico",
    # Scripts
    ".pl", ".py", ".cgi", ".sh", ".bash", ".zsh", ".ksh", ".rb",
    # Per-directory configuration (``.user.ini``)
    ".ini", ".user.ini",
    # Apache per-directory configuration
    ".htaccess",
}

#: Files matched by name, not suffix: ``pathlib`` gives ``.htaccess`` no suffix
#: at all and ``.user.ini`` the suffix ``.ini``.
CONFIG_FILENAMES: set[str] = {".htaccess", ".user.ini"}

#: Directories the tree walk prunes.
#:
#: ``vendor`` and ``node_modules`` are deliberately **not** here. Attackers
#: hide webshells under ``wp-content/plugins/*/vendor`` and
#: ``node_modules/<pkg>/`` precisely because scanners skip dependency folders,
#: and a PHP file inside such a folder is still executed by the web server: the
#: location does not make it inert. Pruning them made every such payload
#: invisible to the scanner (found while re-testing the walker).
#:
#: Only directories that no web request can execute are pruned: VCS metadata,
#: bytecode caches, and Pillar's own state directory. Cost control for large
#: dependency trees belongs to size limits and the allowlist, not to a blanket
#: skip that hands attackers a hiding place.
SKIP_DIRS = {".git", ".svn", "__pycache__", ".pillar"}

#: Distinct high-severity heuristic rules required before heuristics alone may
#: yield :attr:`Verdict.MALICIOUS`.
MIN_INDEPENDENT_HIGH_SIGNALS = 2

#: Heuristic hits on these files never become malicious on heuristics alone.
_HEURISTIC_ONLY_CAPPED_NAMES: frozenset[str] = frozenset({".htaccess"})

#: ``kind`` of a hit that may contribute strong heuristic evidence.  Resolved
#: at import time so this module keeps working if the heuristics module predates
#: the ``kind`` field.
_KIND_INJECTION: str = getattr(heuristics_module, "KIND_INJECTION", "injection")


class Verdict(StrEnum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"


@dataclass
class ScanResult:
    path: str
    verdict: Verdict
    reasons: list[str] = field(default_factory=list)
    matched_hash_type: str | None = None
    yara_rules: list[str] = field(default_factory=list)
    heuristic_hits: list[str] = field(default_factory=list)
    duration_ms: int = 0


class Scanner:
    def __init__(
        self,
        cache: IntelCache,
        yara_engine: YaraEngine | None = None,
        max_file_size_mb: int = 20,
        heuristics_enabled: bool = True,
        follow_symlinks: bool = False,
    ) -> None:
        self._cache = cache
        self._yara = yara_engine or YaraEngine()
        self._max_bytes = max_file_size_mb * 1024 * 1024
        self._heuristics_enabled = heuristics_enabled
        self._follow_symlinks = follow_symlinks
        self._lookup: HashLookup | None = None
        self._lookup_built_at: float = 0.0

    def reload(self, yara_rules_dir: Path | None = None) -> bool:
        """Pick up new YARA rules and force a hash-lookup rebuild.

        Called after a hub installs a new snapshot. Without it a running agent
        keeps matching the rules it compiled at start-up, so a published rule
        fix has no effect until someone restarts the service -- and a hash
        withdrawn upstream stays active for up to the 300 s lookup TTL.

        The hash lookup is cheap to rebuild and already refreshes on a timer;
        clearing it here makes a sync take effect immediately rather than
        eventually.

        Returns:
            ``True`` when the YARA rule set was replaced.
        """
        changed = self._yara.reload(yara_rules_dir)
        self._lookup = None
        self._lookup_built_at = 0.0
        return changed

    def _refresh_lookup(self, ttl: float = 300.0) -> None:
        now = time.time()
        if self._lookup is not None and now - self._lookup_built_at < ttl:
            return
        sha256 = self._cache.hash_values("sha256")
        sha1 = self._cache.hash_values("sha1")
        md5 = self._cache.hash_values("md5")
        self._lookup = HashLookup(sha256=sha256, sha1=sha1, md5=md5)
        self._lookup_built_at = now
        log.info("hash lookup rebuilt: %d indicators", len(self._lookup))

    def scan_file(self, path: Path) -> ScanResult:
        start = time.monotonic()
        result = ScanResult(path=str(path), verdict=Verdict.CLEAN)
        if not self._follow_symlinks and _is_link_like_path(path):
            # Documented symlink policy: a link is never read through, because
            # on shared hosting it can point into another account.
            result.reasons.append(
                "skipped: symlink or reparse point (links are not followed)"
            )
            result.duration_ms = int((time.monotonic() - start) * 1000)
            return result
        try:
            size = path.stat().st_size
        except OSError as exc:
            result.reasons.append(f"stat failed: {exc}")
            result.duration_ms = int((time.monotonic() - start) * 1000)
            return result
        if size > self._max_bytes:
            result.reasons.append(f"skipped: size {size} > limit {self._max_bytes}")
            result.duration_ms = int((time.monotonic() - start) * 1000)
            return result

        self._refresh_lookup()
        assert self._lookup is not None

        # Strong (signature) evidence: either of these is enough on its own.
        strong_evidence = False

        # 1. hash lookup
        try:
            hashes = HashLookup.file_hashes(path)
        except OSError as exc:
            result.reasons.append(f"read failed: {exc}")
            result.duration_ms = int((time.monotonic() - start) * 1000)
            return result
        matched = self._lookup.check(hashes)
        if matched:
            result.matched_hash_type = matched
            result.reasons.append(f"known-bad hash ({matched}) in threat intel")
            strong_evidence = True

        # 2. YARA
        if self._yara.available:
            for m in self._yara.scan_file(path):
                result.yara_rules.append(m.rule)
                result.reasons.append(f"YARA rule {m.rule}")
            if result.yara_rules:
                strong_evidence = True

        # 3. heuristics: aggregated, never strong on their own.
        heuristic_verdict = Verdict.CLEAN
        if self._heuristics_enabled:
            report: HeuristicReport = heuristic_scan_file(str(path), max_bytes=self._max_bytes)
            hits: list[HeuristicHit] = list(getattr(report, "hits", []) or [])
            for hit in hits:
                rule_id = str(getattr(hit, "rule_id", "") or "")
                description = str(getattr(hit, "description", "") or "")
                result.heuristic_hits.append(rule_id)
                result.reasons.append(f"heuristic {rule_id}: {description}")
            heuristic_verdict, notes = _aggregate_heuristics(hits, path=str(path))
            result.reasons.extend(notes)

        result.verdict = Verdict.MALICIOUS if strong_evidence else heuristic_verdict
        result.duration_ms = int((time.monotonic() - start) * 1000)
        return result

    def scan_tree(self, root: Path) -> list[ScanResult]:
        results: list[ScanResult] = []
        root = root.resolve()
        for path in _walk(root, follow_symlinks=self._follow_symlinks):
            suffix = path.suffix.lower()
            if suffix in WEB_EXTENSIONS or path.name.lower() in CONFIG_FILENAMES:
                results.append(self.scan_file(path))
        return results


def _aggregate_heuristics(
    hits: Iterable[HeuristicHit], *, path: str
) -> tuple[Verdict, list[str]]:
    """Map heuristic hits to a verdict under the additive-evidence policy.

    Returns the verdict heuristics alone justify, plus operator-facing notes.

    * only ``high`` hits of ``kind == "injection"`` count as strong signals;
    * :data:`MIN_INDEPENDENT_HIGH_SIGNALS` distinct such rules are required for
      ``malicious`` -- one is ``suspicious``;
    * configuration/behaviour hits (``kind != "injection"``) can never be
      ``malicious``, no matter how many fire;
    * a ``.htaccess`` finding is capped at ``suspicious``.
    """
    signals: list[str] = []
    downgraded: list[str] = []
    weaker: list[str] = []
    for hit in hits:
        rule_id = str(getattr(hit, "rule_id", "") or "")
        severity = str(getattr(hit, "severity", "low") or "low").lower()
        kind = str(getattr(hit, "kind", _KIND_INJECTION) or _KIND_INJECTION)
        if severity != "high":
            if rule_id:
                weaker.append(rule_id)
            continue
        if kind != _KIND_INJECTION:
            # A configuration rewrite or a behaviour finding: worth a look, never
            # enough to delete a file.
            if rule_id:
                downgraded.append(rule_id)
            continue
        if rule_id and rule_id not in signals:
            signals.append(rule_id)

    notes: list[str] = []
    if downgraded:
        notes.append(
            "configuration/behaviour heuristic(s) are capped at suspicious: "
            + ", ".join(downgraded)
        )

    if len(signals) >= MIN_INDEPENDENT_HIGH_SIGNALS:
        notes.append(
            f"{len(signals)} independent high-severity heuristic signals: "
            + ", ".join(signals)
        )
        if _heuristic_only_capped(path):
            notes.append(
                f"{Path(path).name} is never escalated to malicious by heuristics alone; "
                "operator review required"
            )
            return Verdict.SUSPICIOUS, notes
        return Verdict.MALICIOUS, notes

    if len(signals) == 1:
        notes.append(
            f"single high-severity heuristic signal ({signals[0]}): "
            f"at least {MIN_INDEPENDENT_HIGH_SIGNALS} independent signals are required "
            "before a file is called malicious"
        )
        return Verdict.SUSPICIOUS, notes

    if downgraded or weaker:
        return Verdict.SUSPICIOUS, notes
    return Verdict.CLEAN, notes


def _heuristic_only_capped(path: str) -> bool:
    """True when *path* must never become malicious on heuristics alone."""
    try:
        name = Path(path).name.lower()
    except (TypeError, ValueError):  # pragma: no cover - defensive
        return False
    return name in _HEURISTIC_ONLY_CAPPED_NAMES


# --- symlink-safe iterative walker ----------------------------------------

#: ``O_NOFOLLOW``/``O_DIRECTORY`` are POSIX-only; ``getattr`` keeps the module
#: importable (and the walker working) on Windows, where the flags do not exist.
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_NOFOLLOW_SUPPORTED = bool(_O_NOFOLLOW) and bool(_O_DIRECTORY)

#: Windows marks junctions (and symlinks) with this attribute; a junction is not
#: a symlink to Python but escapes the root just as well.
_REPARSE_POINT_ATTRIBUTE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)


class _DirEntryLike(Protocol):
    """The subset of :class:`os.DirEntry` the walker depends on.

    Injection point for tests: :func:`_walk` accepts any iterable of objects
    with this shape, so the loop-termination logic can be exercised on every
    platform without creating real symlinks.
    """

    @property
    def name(self) -> str: ...

    def is_symlink(self) -> bool: ...

    def is_dir(self, *, follow_symlinks: bool = True) -> bool: ...

    def stat(self, *, follow_symlinks: bool = True) -> os.stat_result: ...


EntryIterator = Callable[[str], Iterable[_DirEntryLike]]


@dataclass(frozen=True)
class _OpenedDirEntry:
    """An entry listed through an ``O_NOFOLLOW`` directory descriptor.

    ``stat_result`` is already an ``lstat`` taken relative to the open
    descriptor, so it cannot be swapped between listing and classification.

    Callers must only ask for ``follow_symlinks=False``: following would
    reintroduce the very race the descriptor exists to close.
    """

    name: str
    stat_result: os.stat_result

    def is_symlink(self) -> bool:
        return stat.S_ISLNK(self.stat_result.st_mode)

    def is_dir(self, *, follow_symlinks: bool = True) -> bool:
        return stat.S_ISDIR(self.stat_result.st_mode)

    def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
        return self.stat_result


def _is_link_like_path(path: Path) -> bool:
    """True when *path* is a symlink, a junction or any other reparse point.

    ``Path.is_symlink()`` is False for a Windows junction, which escapes the
    scan root exactly like a symlink does, so the reparse-point attribute has to
    be checked too.  Unreadable entries count as links: refusing them keeps a
    direct scan from reaching another account through a link the walker cannot
    classify.
    """
    try:
        if path.is_symlink():
            return True
        attributes = getattr(path.stat(follow_symlinks=False), "st_file_attributes", 0)
    except OSError:
        return False
    if not _REPARSE_POINT_ATTRIBUTE:
        return False
    return bool(attributes & _REPARSE_POINT_ATTRIBUTE)


def _is_link_like(entry: _DirEntryLike) -> bool:
    """True for symlinks, junctions and any other reparse point.

    A junction is not a symlink to Windows, but it is exactly as good at
    escaping the scan root or forming a loop, so it must be skipped as well.
    """
    try:
        if entry.is_symlink():
            return True
        entry_stat = entry.stat(follow_symlinks=False)
    except OSError:
        # Cannot classify the entry: treat it as a link so it is skipped.
        return True
    if not _REPARSE_POINT_ATTRIBUTE:
        return False
    return bool(getattr(entry_stat, "st_file_attributes", 0) & _REPARSE_POINT_ATTRIBUTE)


def _stat_identity(entry_stat: os.stat_result, path: str) -> tuple[object, ...]:
    """A hashable identity for a filesystem object.

    ``(st_dev, st_ino)`` is the portable answer; filesystems without a usable
    inode number (some SMB/NTFS mounts report 0) fall back to the resolved
    path, which cannot alias either.
    """
    inode = getattr(entry_stat, "st_ino", 0)
    device = getattr(entry_stat, "st_dev", 0)
    if inode:
        return ("inode", device, inode)
    return ("path", os.path.normcase(os.path.normpath(os.path.abspath(path))))


def _path_identity(path: str) -> tuple[object, ...] | None:
    try:
        entry_stat = os.stat(path)
    except OSError:
        return None
    if not stat.S_ISDIR(entry_stat.st_mode):
        return None
    return _stat_identity(entry_stat, path)


def _is_within(root: str, candidate: str) -> bool:
    """True when *candidate* is *root* or lives below it (case-aware)."""
    try:
        norm_root = os.path.normcase(os.path.normpath(root))
        norm_candidate = os.path.normcase(os.path.normpath(candidate))
        return os.path.commonpath([norm_root, norm_candidate]) == norm_root
    except ValueError:
        # Different drives on Windows: not comparable, so not contained.
        return False


def _resolved_within(root: str, path: str) -> str | None:
    """Resolve *path* through its links; return it only if it stays in *root*."""
    try:
        resolved = os.path.realpath(path)
    except OSError:  # pragma: no cover - realpath is very forgiving
        return None
    return resolved if _is_within(root, resolved) else None


def _list_dir(path: str, *, root: bool = False) -> list[_DirEntryLike]:
    """List *path* without ever following a symlinked directory.

    On platforms with ``O_NOFOLLOW`` the directory is opened with
    ``O_DIRECTORY | O_NOFOLLOW`` and listed through that descriptor: a
    directory swapped for a symlink between the walker's decision and the open
    fails with ``ELOOP`` instead of scanning the link's target.  Windows has
    neither flag, so the plain listing is used and entries are classified with
    ``lstat`` -- degraded against a race, but correct for links that are simply
    present, and it never raises.
    """
    if _NOFOLLOW_SUPPORTED:
        flags = os.O_RDONLY | _O_DIRECTORY
        if not root:
            flags |= _O_NOFOLLOW
        try:
            dir_fd = os.open(path, flags)
        except OSError:
            return []
        try:
            try:
                raw_names = os.listdir(dir_fd)
            except OSError:
                return []
            entries: list[_DirEntryLike] = []
            for raw_name in raw_names:
                name = os.fsdecode(raw_name) if isinstance(raw_name, bytes) else raw_name
                try:
                    entry_stat = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                except OSError:
                    continue
                entries.append(_OpenedDirEntry(name=name, stat_result=entry_stat))
            return entries
        finally:
            os.close(dir_fd)

    try:
        scanned: list[_DirEntryLike] = []
        with os.scandir(path) as iterator:
            for entry in iterator:
                scanned.append(entry)
        return scanned
    except OSError:
        return []


def _list_entries(
    path: str,
    *,
    root: bool,
    entry_iterator: EntryIterator | None,
) -> list[_DirEntryLike]:
    if entry_iterator is not None:
        try:
            return list(entry_iterator(path))
        except OSError:
            return []
    return _list_dir(path, root=root)


def _walk(
    root: Path,
    *,
    follow_symlinks: bool = False,
    entry_iterator: EntryIterator | None = None,
) -> Iterator[Path]:
    """Yield the regular files below *root*, iteratively and symlink-safely.

    Policy:

    * symbolic links (and Windows reparse points, i.e. junctions) are **not**
      followed.  A link to a directory is never descended into, which removes
      both the loop/DoS vector and the cross-account read on shared hosting;
    * a link to a file is reported only when ``follow_symlinks=True`` **and**
      its target resolves inside *root*; a link pointing outside the root is
      dropped even then;
    * each ``(st_dev, st_ino)`` is visited at most once, so hardlinked
      directories and bind mounts terminate as well;
    * the walk is a stack, not recursion: a 20k-deep tree cannot hit the
      interpreter's recursion limit;
    * filesystem errors (permissions, races, vanished entries) skip the entry
      and never propagate.

    *entry_iterator* is a test seam: it replaces the filesystem listing with a
    fake one so the loop-termination logic can be tested on platforms where
    symlinks cannot be created.
    """
    root_str = os.path.abspath(str(root))
    try:
        real_root = os.path.realpath(root_str)
    except OSError:  # pragma: no cover - realpath is very forgiving
        real_root = root_str

    root_identity = _path_identity(root_str)
    if root_identity is None:
        return

    visited_dirs: set[tuple[object, ...]] = {root_identity}
    seen_files: set[tuple[object, ...]] = set()
    stack: list[str] = [root_str]

    while stack:
        current = stack.pop()
        entries = _list_entries(
            current,
            root=(current == root_str),
            entry_iterator=entry_iterator,
        )
        for entry in entries:
            name = entry.name
            path = os.path.join(current, name)

            if _is_link_like(entry):
                if not follow_symlinks:
                    continue
                if _resolved_within(real_root, path) is None:
                    continue
                try:
                    link_stat = os.stat(path)
                except OSError:
                    continue
                if not stat.S_ISREG(link_stat.st_mode):
                    continue
                identity = _stat_identity(link_stat, path)
                if identity in seen_files:
                    continue
                seen_files.add(identity)
                yield Path(path)
                continue

            try:
                entry_stat = entry.stat(follow_symlinks=False)
            except OSError:
                continue

            if stat.S_ISDIR(entry_stat.st_mode):
                if name in SKIP_DIRS:
                    continue
                identity = _stat_identity(entry_stat, path)
                if identity in visited_dirs:
                    continue
                visited_dirs.add(identity)
                stack.append(path)
            elif stat.S_ISREG(entry_stat.st_mode):
                identity = _stat_identity(entry_stat, path)
                if identity in seen_files:
                    continue
                seen_files.add(identity)
                yield Path(path)
            # Anything else (socket, fifo, device) is not a scannable file.
