"""Compile every candidate rule file on its own, and report what fails and why.

A file that does not compile is **rejected, not fatal**: the whole collection only
fails if a source yields nothing usable. That matches both the client's behaviour
(it bisects and drops offenders) and the spec's "a failing file goes into
``rejected`` with a reason".

Why ``filepaths=`` and not ``sources=`` (H0 §2b D4): ``sources=`` compiles from
strings and therefore has no base directory, so a rule that uses YARA ``include``
fails with *can't open include file* even when its siblings exist. ``filepaths=``
resolves ``include`` relative to the file, which is how the client compiles.

Consequence, and it is deliberate: ``php-malware-finder``'s ``data/php.yar`` does
``include "whitelist.yar"``, and the whitelists are excluded by `sources.toml`
(they are not standalone rules). That file is therefore rejected here — with the
compile error as the reason — exactly as H0 C6 requires, rather than being
special-cased or rewritten.
"""

from __future__ import annotations

import logging
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from pillar_hub._vendor.scanner.yara_engine import BUILTIN_RULES
from pillar_hub.collect.rules.fetch import FetchedSource

log = logging.getLogger(__name__)

#: How many rules the built-in fallback pack declares. Mirrors ``YaraEngine``,
#: which sets ``_rule_count = 3`` when it falls back to ``BUILTIN_RULES``.
BUILTIN_RULE_COUNT: Final = 3

#: Cap on how much of a compile error message is kept in a report.
MAX_REASON_CHARS: Final = 300

#: ``rule Name`` / ``private rule Name`` at the start of a line. Used only to
#: *report* duplicate rule names across sources; it never rewrites content.
_RULE_NAME_RE: Final = re.compile(r"(?m)^\s*(?:private\s+)?rule\s+([A-Za-z_][A-Za-z0-9_]*)")

#: Cap on rule names parsed from one file, so a pathological input cannot make
#: the reporting step quadratic.
MAX_RULE_NAMES_PER_FILE: Final = 20_000


@dataclass(frozen=True)
class CompiledFile:
    """A rule file that compiled standalone, with the rule names it defines."""

    source_id: str
    path: str
    data: bytes
    rule_names: tuple[str, ...]


@dataclass(frozen=True)
class RejectedFile:
    """A rule file that did not compile standalone, with the compiler's reason."""

    source_id: str
    path: str
    reason: str


@dataclass(frozen=True)
class CompileReport:
    """The outcome of the compile pass over every fetched source."""

    compiled: tuple[CompiledFile, ...] = ()
    rejected: tuple[RejectedFile, ...] = ()
    #: Rule names defined by more than one file, as
    #: ``(rule_name, ((source_id, path), ...))``, sorted by rule name.
    duplicate_rule_names: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = ()
    #: True when ``yara-python`` is unavailable, so nothing was actually compiled.
    #: Callers must treat this as "unverified", never as "clean".
    unavailable: bool = False


def rule_names(text: str) -> tuple[str, ...]:
    """Return the rule names declared in a rule source, in file order."""
    names: list[str] = []
    for index, match in enumerate(_RULE_NAME_RE.finditer(text)):
        if index >= MAX_RULE_NAMES_PER_FILE:
            break
        names.append(match.group(1))
    return tuple(names)


def duplicate_rule_names(
    compiled: tuple[CompiledFile, ...],
) -> tuple[tuple[str, tuple[tuple[str, str], ...]], ...]:
    """Find rule names defined by more than one file, across all sources.

    Reported, never "fixed": HC-3 forbids rewriting rule content, and the client
    resolves a cross-file duplicate by keeping the first compilable half. The
    point of the report is that the collision is *visible* — the current flat
    layout makes it silent (H0 §2b D3).
    """
    owners: dict[str, list[tuple[str, str]]] = {}
    for item in compiled:
        for name in item.rule_names:
            owners.setdefault(name, []).append((item.source_id, item.path))

    duplicates: list[tuple[str, tuple[tuple[str, str], ...]]] = []
    for name in sorted(owners):
        where = owners[name]
        # A file that declares the same rule twice is a different (also real)
        # problem; only count collisions that span distinct files.
        if len({location for location in where}) > 1:
            duplicates.append((name, tuple(sorted(where))))
    return tuple(duplicates)


def _write_temp_tree(root: Path, files: tuple[tuple[str, bytes], ...]) -> dict[str, Path]:
    """Materialise files under ``root`` and return their on-disk paths."""
    written: dict[str, Path] = {}
    for relative, data in files:
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        written[relative] = target
    return written


def compile_sources(
    sources: tuple[FetchedSource, ...],
    *,
    work_dir: Path,
) -> CompileReport:
    """Compile every fetched file on its own, with its source's siblings present.

    Each source is materialised into its own directory under ``work_dir`` so a
    rule's ``include`` can resolve against its own source (and only its own
    source — a rule may not reach into another repository).

    Args:
        sources: Fetched sources, in the order they should be reported.
        work_dir: Scratch directory; wiped by the caller.

    Returns:
        A :class:`CompileReport`. Never raises for a single bad file.
    """
    try:
        import yara  # type: ignore[import-untyped]
    except ImportError:  # pragma: no cover - yara-python is a hard dependency
        return CompileReport(unavailable=True)

    compiled: list[CompiledFile] = []
    rejected: list[RejectedFile] = []

    for fetched in sources:
        source_root = Path(work_dir) / fetched.source.id
        source_root.mkdir(parents=True, exist_ok=True)
        on_disk = _write_temp_tree(
            source_root, tuple((item.path, item.data) for item in fetched.files)
        )
        for item in fetched.files:
            target = on_disk[item.path]
            try:
                # A single-file compile: no other file can mask this one's error,
                # and `include` resolves relative to the file's own directory.
                yara.compile(filepaths={f"{fetched.source.id}/{item.path}": str(target)})
            except Exception as exc:  # noqa: BLE001 - any compile error rejects one file
                reason = str(exc).strip().replace("\n", " ")
                if len(reason) > MAX_REASON_CHARS:
                    reason = reason[:MAX_REASON_CHARS] + "..."
                rejected.append(
                    RejectedFile(source_id=fetched.source.id, path=item.path, reason=reason)
                )
                continue
            compiled.append(
                CompiledFile(
                    source_id=fetched.source.id,
                    path=item.path,
                    data=item.data,
                    rule_names=rule_names(item.data.decode("utf-8", errors="replace")),
                )
            )

    return CompileReport(
        compiled=tuple(compiled),
        rejected=tuple(rejected),
        duplicate_rule_names=duplicate_rule_names(tuple(compiled)),
    )


def duplicate_summary(
    duplicates: tuple[tuple[str, tuple[tuple[str, str], ...]], ...],
) -> list[str]:
    """Render the duplicate-name report as one line per collision."""
    return [
        f"rule {name!r} is defined in {len(where)} files: "
        + ", ".join(f"{source_id}/{path}" for source_id, path in where)
        for name, where in duplicates
    ]


# ---------------------------------------------------------------------------
# compiling a shipped member set (build, manifest qa block, and QA all use this)
# ---------------------------------------------------------------------------


class MemberEngineUnavailable(RuntimeError):
    """``yara-python`` is not installed, so nothing can be proven about a pack."""


@dataclass(frozen=True)
class MemberMatch:
    """One YARA match, shaped like ``pillar_hub._vendor.scanner.yara_engine.YaraMatch``.

    Duck-typed on purpose: :class:`MemberEngine` is passed to code written against
    ``YaraEngine`` (the benign-corpus scan in ``pillar_hub.qa``), and that code
    reads ``.rule`` and ``.namespace``. Nothing else is needed.
    """

    rule: str
    namespace: str


@dataclass
class MemberEngine:
    """A compiled view of exactly the files a bundle ships.

    This exists so the builder, the manifest's ``qa`` block and the QA gate can
    all measure the **same member set** (H0 §2b D5). Feeding them a directory
    instead is the defect that let a published snapshot carry
    ``benign_malicious_verdicts: 3``: the builder measured the raw source tree,
    QA measured the shipped tar, and nothing compared the two.

    It deliberately mirrors :class:`pillar_hub._vendor.scanner.yara_engine.YaraEngine`'s
    duck-typed surface (``available``, ``rule_count``, ``skipped_count``,
    ``scan_file``, ``scan_data``) so :func:`pillar_hub.qa.measure_benign_corpus`
    can take either one without special-casing. The **unit is the same too**:
    ``rule_count`` counts *files* that compiled, exactly as ``YaraEngine`` does
    (``len(good)`` at ``yara_engine.py:173``), so the manifest's ``rule_count``
    and QA's independent count stay comparable.

    Members are compiled with a namespace derived from the member name, which is
    how the client namespaces them too (HC-5). Rules are never rewritten.

    Args:
        members: ``(member name, content)`` pairs, exactly as they ship.
        strip_prefix: A leading path component to remove before deriving the
            namespace (``"yara-rules/"`` for a structured bundle, ``""`` for the
            legacy flat layout).
    """

    members: tuple[tuple[str, bytes], ...]
    strip_prefix: str = ""
    #: The compiled ``yara.Rules`` object, if any. ``Any`` because ``yara-python``
    #: ships no type information (it is imported with ``# type: ignore``); the
    #: attribute access below is the documented API.
    _rules: Any = field(default=None, init=False, repr=False)
    #: The ``yara`` module, kept so the compile calls are typed rather than
    #: reached through an ``object`` handle.
    _yara: Any = field(default=None, init=False, repr=False)
    _rule_count: int = field(default=0, init=False)
    _skipped: int = field(default=0, init=False)
    _unavailable: bool = field(default=False, init=False)
    _skipped_names: list[str] = field(default_factory=list, init=False, repr=False)
    #: Working directory holding the members at their relative paths, so
    #: ``filepaths=`` can resolve ``include``. Kept alive for the object's lifetime.
    _work_dir: Any = field(default=None, init=False, repr=False)
    #: ``(namespace, first relative path, colliding relative path)`` for members
    #: that resolve to the same client namespace. This is a REAL conflict -- the
    #: client would overlay one file on the other -- so it is reported.
    _namespace_collisions: list[tuple[str, str, str]] = field(
        default_factory=list, init=False, repr=False
    )

    def __post_init__(self) -> None:
        try:
            import yara  # type: ignore[import-untyped]
        except ImportError:  # pragma: no cover - hard dependency of the hub
            self._unavailable = True
            return

        self._yara = yara
        namespaced = self._namespaced_sources()
        if not namespaced:
            # An empty pack is legitimate (a hub with no external rules). It must
            # still behave like ``YaraEngine(<empty dir>)``, which falls back to
            # the built-in PHP/webshell rules rather than disabling YARA -- so the
            # benign-corpus scan keeps a meaningful rule set to measure against.
            try:
                self._rules = yara.compile(sources={"pillar_builtin": BUILTIN_RULES})
            except Exception:  # pragma: no cover - the builtin pack is tested upstream
                log.exception("yara: the built-in rule pack does not compile")
                return
            self._rule_count = BUILTIN_RULE_COUNT
            return

        # Materialise the members at their real relative paths and compile with
        # ``filepaths=``, NOT ``sources=``.
        #
        # This is the whole of the Finding-3 fix: ``sources=`` compiles from strings
        # and therefore has no base directory, so a rule using YARA ``include`` fails
        # with "can't open include file" even when its sibling *is* shipped. The
        # collector compiles with ``filepaths=``, the client compiles with
        # ``filepaths=`` (HC-5), so the builder and QA must too -- otherwise a file
        # that compiles at collection is counted as skipped here, and the two paths
        # disagree about the same pack. That divergence is what made
        # ``Pressidium-commons-init.yar`` and the ``malware-unique-strings*`` wrappers
        # compile at collect time and fail at build/QA time.
        #
        # This is NOT the "extract to a flat directory and glob it" defect: every
        # path is written and passed explicitly, so a nested member is a first-class
        # rule and no directory listing ever decides what compiles.
        self._work_dir = tempfile.TemporaryDirectory(prefix="pillar-member-engine-")
        root = Path(self._work_dir.name)
        filepaths: dict[str, Path] = {}
        for namespace, (relative, data) in namespaced.items():
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            filepaths[namespace] = target

        good = self._largest_compilable(filepaths)
        if not good:
            # Everything was rejected. Record the count before returning: a pack
            # whose files all fail must report N skipped, not 0 — otherwise a
            # wholly-broken pack looks like a clean empty one.
            self._skipped = len(namespaced)
            return
        try:
            self._rules = yara.compile(filepaths={ns: str(p) for ns, p in good.items()})
        except Exception:  # pragma: no cover - _largest_compilable proved it compiles
            log.warning("yara: final compile of the shipped member set failed")
            return
        self._rule_count = len(good)
        # ``skipped`` counts member *files* that did not make it, matching
        # YaraEngine's unit. A file rejected for a cross-file conflict is skipped.
        self._skipped = len(namespaced) - len(good)

    def _namespaced_sources(self) -> dict[str, tuple[str, bytes]]:
        """Map ``client namespace -> (relative path, content)`` for every rule member.

        The namespace is **the one the client composes** (HC-5):
        ``"<source_id>/<basename>"`` for a structured pack, and the bare basename
        for the legacy flat layout. Using the same key here as the client means the
        measured rule set and the installed rule set are named identically, so a
        report of "129 compile" describes exactly what a client will load.

        A second member resolving to an existing key is a real conflict — the client
        would overwrite one namespace with the other — so it is recorded and later
        reported as a hard failure rather than silently renamed.
        """
        namespaced: dict[str, tuple[str, bytes]] = {}
        for name, data in self.members:
            relative = name
            if self.strip_prefix and relative.startswith(self.strip_prefix):
                relative = relative[len(self.strip_prefix) :]
            if not relative.lower().endswith((".yar", ".yara")):
                continue
            basename = relative.rsplit("/", 1)[-1]
            if "/" in relative:
                source_id = relative.split("/", 1)[0]
                namespace = f"{source_id}/{basename}"
            else:
                namespace = basename
            if namespace in namespaced:
                self._namespace_collisions.append((namespace, namespaced[namespace][0], relative))
                continue
            namespaced[namespace] = (relative, data)
        return namespaced

    def _largest_compilable(self, filepaths: dict[str, Path]) -> dict[str, Path]:
        """Return the largest subset of ``filepaths`` that compiles as one unit.

        Mirrors ``YaraEngine._largest_compilable``: one malformed rule must not
        disable the whole pack, and a cross-file conflict is resolved by keeping the
        first compilable half. Only the *set* is decided here; the content is never
        touched.
        """
        compile_fn = self._yara.compile
        try:
            compile_fn(filepaths={ns: str(p) for ns, p in filepaths.items()})
            return filepaths
        except Exception:  # noqa: BLE001 - any compile failure means bisect
            pass

        if len(filepaths) == 1:
            name = next(iter(filepaths))
            log.warning("yara: shipped member %s does not compile; excluded", name)
            self._skipped_names.append(name)
            return {}

        names = list(filepaths)
        middle = len(names) // 2
        left = self._largest_compilable({n: filepaths[n] for n in names[:middle]})
        right = self._largest_compilable({n: filepaths[n] for n in names[middle:]})
        merged = {**left, **right}
        if len(merged) < len(filepaths):
            try:
                compile_fn(filepaths={ns: str(p) for ns, p in merged.items()})
            except Exception:  # noqa: BLE001 - cross-file conflict
                log.warning(
                    "yara: cross-file rule-name conflict in the shipped pack; "
                    "keeping the first half"
                )
                return left
        return merged

    @property
    def available(self) -> bool:
        """Whether a compiler was present and something was compiled."""
        return self._rules is not None

    @property
    def unavailable(self) -> bool:
        """Whether ``yara-python`` itself was missing (different from "empty pack")."""
        return self._unavailable

    @property
    def rule_count(self) -> int:
        """Number of rule **files** compiled (the same unit as ``YaraEngine``)."""
        return self._rule_count

    @property
    def namespace_collisions(self) -> tuple[tuple[str, str, str], ...]:
        """Members that resolve to the same client namespace: a real conflict.

        Two shipped files landing on one ``<source_id>/<basename>`` key would have
        the client's extractor overlay one on the other with no log line, so this —
        unlike a duplicate *rule name* in two different namespaces — must fail the
        gate.
        """
        return tuple(self._namespace_collisions)

    @property
    def skipped_count(self) -> int:
        """Number of rule files that did not compile."""
        return self._skipped

    @property
    def shipped_rule_files(self) -> int:
        """Number of ``.yar``/``.yara`` members in the pack, compiled or not."""
        count = 0
        for name, _data in self.members:
            relative = name
            if self.strip_prefix and relative.startswith(self.strip_prefix):
                relative = relative[len(self.strip_prefix) :]
            if relative.lower().endswith((".yar", ".yara")):
                count += 1
        return count

    def scan_data(self, data: bytes, timeout: int = 30) -> list[MemberMatch]:
        """Scan bytes; returns matches, or ``[]`` when unavailable."""
        if self._rules is None:
            return []
        matcher = self._rules.match
        try:
            matches = matcher(data=data, timeout=timeout)
        except Exception:  # noqa: BLE001 - a scan error is not a match
            return []
        return [MemberMatch(rule=match.rule, namespace=match.namespace) for match in matches]

    def scan_file(self, path: Path, timeout: int = 30) -> list[MemberMatch]:
        """Scan a file; returns matches, or ``[]`` when unavailable."""
        if self._rules is None:
            return []
        matcher = self._rules.match
        try:
            matches = matcher(str(path), timeout=timeout)
        except Exception:  # noqa: BLE001 - a scan error is not a match
            return []
        return [MemberMatch(rule=match.rule, namespace=match.namespace) for match in matches]


__all__ = [
    "CompileReport",
    "CompiledFile",
    "MemberEngine",
    "MemberEngineUnavailable",
    "MemberMatch",
    "RejectedFile",
    "compile_sources",
    "duplicate_rule_names",
    "duplicate_summary",
    "rule_names",
]
