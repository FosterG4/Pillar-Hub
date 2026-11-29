"""The publish gate: refuse a snapshot that is not safe to ship.

The hub is a supply-chain point (spec §6): one bad bundle reaches every cPanel
server. The builder writes a snapshot and the signer signs it, so QA sits
between them and is the last automated chance to refuse. Its bias is therefore
**fail closed**: a check that cannot be performed is a failure, not a warning.
A gate that degrades to "probably fine" is worse than no gate, because the
signature makes the result look trustworthy.

Six checks, all mandatory (CONTRACT §4, spec §4.1):

1. **part integrity** -- every part file exists with the size and sha256 the
   manifest claims, every JSON part parses, and ``waf-rules.json`` loads through
   the client's own ``RulePack.load``;
2. **WAF rules** -- both artifacts describe the same rules
   (:func:`pillar_hub.rules_convert.equivalence_report`), every generated line
   parses under the C parser's rules, and every pattern is representable for
   PCRE2. See the honesty note below;
3. **YARA pack** -- the shipped tar is flat and non-hostile, its rules compile
   through :class:`pillar.scanner.yara_engine.YaraEngine`, and the skip ratio is
   within ``qa_max_skipped_rule_ratio``;
4. **benign corpus** -- every file of ``tests/corpus/benign/`` is scanned with
   the candidate rules; a single ``MALICIOUS`` verdict fails the build;
5. **size/item delta** -- no part may shrink by more than
   ``qa_max_item_drop_ratio`` versus the previous snapshot, so a truncated
   upstream download cannot silently empty the blocklist;
6. **version** -- the candidate version must be strictly greater than the last
   one already on disk or published.

Honesty note on PCRE2 (CONTRACT §4 item 2)
------------------------------------------
This module has no PCRE2 binding and does **not** shell out to PHP, so it cannot
compile a pattern with the real engine. What it does instead is a
*syntax-subset* check (:func:`pillar_hub.rules_convert.pcre2_subset_problems`):
it rejects exactly the constructs that Python :mod:`re` accepts but PCRE2 -- or
the line format itself -- cannot carry, and it validates the generated line
against the field rules the C parser actually implements. Real PCRE2 compilation
is covered by the repository's own PHP test suite (``waf/ext/tests/*.phpt``).
Calling this "PCRE2 compiled" would be a lie, and a gate that lies is the exact
failure mode this repo is trying to remove.

Honesty note on the YARA engine
-------------------------------
``YaraEngine`` silently disables itself when ``yara-python`` is not installed.
A hub without it can build but cannot prove the pack compiles, so check 3
**fails** in that case with an explicit message rather than reporting a green
"0 skipped" that means nothing.

The empty-cache scan (item 4)
-----------------------------
The shipped hash blocklist is a set of known-bad hashes. Scanning the benign
corpus through the client pipeline with that list loaded would let the *data*
condemn a corpus file -- a bug in the hash list masquerading as a rule false
positive. The scan therefore uses a fresh, empty ``IntelCache`` in a temp
directory, so only the candidate YARA rules and heuristics can produce a
verdict. WAF hits over whole-file contents are recorded as evidence only: the
WAF rules are written for request parameters, and a PHP file legitimately opens
with ``<?php``.
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import re
import tarfile
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

import zstandard

from pillar_common import bundle
from pillar_common.bundle import BuildResult, Manifest, PartInfo
from pillar_hub._vendor.intel.cache import IntelCache
from pillar_hub._vendor.scanner.pipeline import Scanner, Verdict
from pillar_hub._vendor.scanner.yara_engine import YaraEngine
from pillar_hub._vendor.waf.rules import RuleEngine, RulePack
from pillar_hub._vendor.waf.supervised import SupervisedModel
from pillar_hub.collect.rules.compile_check import MemberEngine, rule_names
from pillar_hub.rules_convert import (
    ConversionError,
    equivalence_report,
    parse_c_line,
    pcre2_subset_problems,
)
from pillar_hub.settings import HubSettings

log = logging.getLogger(__name__)

#: Stable check names; the CLI and tests key off these.
CHECK_PARTS: Final = "part_integrity"
CHECK_WAF: Final = "waf_rules"
CHECK_YARA: Final = "yara_pack"
CHECK_CORPUS: Final = "benign_corpus"
CHECK_DELTA: Final = "size_delta"
CHECK_VERSION: Final = "version"

#: Key the builder writes into the manifest's signed ``qa`` block when an accepted
#: rule drop was explained. QA reads it back so the exemption applies to the
#: transition it authorised, not to every later build (see
#: :meth:`QaGate._drop_reason_applies`).
RULE_DROP_REASON_KEY: Final = "rule_drop_reason"

#: Cap on corpus file size the gate will read: the corpus is small by design,
#: and QA must not follow an operator's accidental 2 GiB file.
MAX_CORPUS_FILE_BYTES: Final = 8 * 1024 * 1024

#: Cap on members/size when reading back the shipped YARA tar. Mirrors the
#: hostile-archive caps the client applies, so QA cannot be used as a way to
#: get a hostile archive past the build.
MAX_TAR_MEMBERS: Final = 50_000
MAX_TAR_UNCOMPRESSED_BYTES: Final = 256 * 1024 * 1024
#: Upper bound on the decompressed tar itself, so a decompression bomb reaching
#: QA cannot exhaust memory before the member caps are applied.
MAX_TAR_BYTES: Final = MAX_TAR_UNCOMPRESSED_BYTES + 64 * 1024 * 1024

#: The tarball prefix HC-2 puts on every structured member.
YARA_PREFIX: Final = "yara-rules/"

#: Metadata members inside that prefix (HC-2/HC-3).
YARA_INDEX_NAME: Final = "INDEX.json"
YARA_NOTICE_NAME: Final = "NOTICE.txt"

#: Problems reported per check before the list is truncated (readability).
MAX_REPORTED_PROBLEMS: Final = 10


# --------------------------------------------------------------------------
# report value objects
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class QaReport:
    """The outcome of a QA run.

    ``ok`` is only true when every check passed. ``checks`` maps a check name to
    ``"pass"`` or ``"fail: <reason>"`` so the CLI can show what was measured, and
    the two benign-corpus counters are recorded into the manifest's ``qa``
    block (§1.3) so the client can see what the gate observed.
    """

    ok: bool
    failures: list[str]
    checks: dict[str, str]
    benign_corpus_files: int
    benign_malicious_verdicts: int


@dataclass(frozen=True)
class BenignScan:
    """What a benign-corpus scan measured.

    ``waf_hits`` counts high-severity ``block`` WAF rules matched against the
    corpus file *text*. It is evidence, not a verdict: WAF rules describe
    request parameters, not source files. Only ``malicious_verdicts`` -- the
    scanner/YARA verdict -- decides the gate.
    """

    files: int
    malicious_verdicts: int
    waf_hits: int
    details: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------
# locating the read-only data the gate scans
# --------------------------------------------------------------------------


def resolve_benign_corpus(settings: HubSettings) -> Path | None:
    """The benign corpus the false-positive gate scans.

    Resolved from the hub's own settings, whose default is the copy **vendored in
    this package** (``pillar_hub/data/benign-corpus``). The gate's contract is
    this repo's responsibility: reading it out of a Pillar checkout would mean a
    reorganisation in another repository silently changes what the hub agrees to
    publish, and the hub server is not supposed to host a Pillar deployment at
    all.
    """
    candidate = Path(settings.resolved_qa_benign_corpus_dir)
    return candidate if candidate.is_dir() else None


# --------------------------------------------------------------------------
# benign corpus measurement (also used by the builder's manifest qa block)
# --------------------------------------------------------------------------


def _corpus_files(corpus_dir: Path) -> list[Path]:
    """Every regular file in the corpus, sorted for a stable count."""
    files: list[Path] = []
    for path in sorted(Path(corpus_dir).rglob("*")):
        try:
            if path.is_file() and not path.is_symlink():
                files.append(path)
        except OSError:  # pragma: no cover - racing delete
            continue
    return files


def measure_benign_corpus(
    corpus_dir: Path,
    *,
    yara_rules_dir: Path | None,
    waf_pack: RulePack | None = None,
    max_file_bytes: int = MAX_CORPUS_FILE_BYTES,
) -> BenignScan:
    """Scan every benign corpus file with the candidate rules.

    The scan deliberately runs through the client's own pipeline
    (:class:`pillar.scanner.pipeline.Scanner`) against a **fresh empty**
    ``IntelCache``: the candidate YARA rules and the heuristics must not condemn
    a benign file, and the shipped hash list must not be able to make that
    decision for them. ``YaraEngine.scan_data`` is used as a second, path-
    independent look at the file bytes, so a rule that only fires when the file
    is handed over as data (no extension-based filtering) is still caught.

    Args:
        corpus_dir: Directory of benign samples; missing means zero files.
        yara_rules_dir: Directory of candidate ``.yar``/``.yara`` files.
        waf_pack: Candidate WAF rules, evaluated for evidence only.
        max_file_bytes: Files larger than this are skipped (the corpus is small).

    Returns:
        A :class:`BenignScan`; ``malicious_verdicts > 0`` must fail the gate.
    """
    corpus_dir = Path(corpus_dir)
    files = _corpus_files(corpus_dir) if corpus_dir.is_dir() else []
    if not files:
        log.warning("benign corpus %s is empty or missing", corpus_dir)
        return BenignScan(files=0, malicious_verdicts=0, waf_hits=0, details=[])

    engine = YaraEngine(yara_rules_dir)
    waf_engine = RuleEngine(waf_pack) if waf_pack is not None else None
    malicious = 0
    waf_hits = 0
    details: list[str] = []

    with tempfile.TemporaryDirectory(prefix="pillar-qa-cache-") as tmp:
        cache = IntelCache(Path(tmp) / "empty.db")
        try:
            scanner = Scanner(cache=cache, yara_engine=engine)
            for path in files:
                try:
                    if path.stat().st_size > max_file_bytes:
                        details.append(f"{path.name}: skipped, larger than {max_file_bytes} bytes")
                        continue
                except OSError as exc:  # pragma: no cover - racing delete
                    details.append(f"{path.name}: unreadable ({exc})")
                    continue

                try:
                    result = scanner.scan_file(path)
                except Exception as exc:  # pragma: no cover - engine boundaries
                    malicious += 1
                    details.append(f"{path.name}: scan failed ({exc})")
                    continue
                if result.verdict == Verdict.MALICIOUS:
                    malicious += 1
                    details.append(
                        f"{path.name}: MALICIOUS ({'; '.join(result.reasons) or 'no reason given'})"
                    )

                # Second look: scan the bytes as data, independent of the path.
                try:
                    payload = path.read_bytes()
                except OSError as exc:  # pragma: no cover
                    details.append(f"{path.name}: unreadable ({exc})")
                    continue
                if engine.available:
                    data_matches = engine.scan_data(payload)
                    if data_matches and result.verdict != Verdict.MALICIOUS:
                        malicious += 1
                        details.append(
                            f"{path.name}: MALICIOUS by data scan "
                            f"({', '.join(m.rule for m in data_matches)})"
                        )

                if waf_engine is not None:
                    text = payload.decode("utf-8", errors="replace")
                    waf_hits += _count_waf_block_hits(waf_engine, text)
        finally:
            cache.close()

    return BenignScan(
        files=len(files),
        malicious_verdicts=malicious,
        waf_hits=waf_hits,
        details=details,
    )


def measure_benign_corpus_members(
    corpus_dir: Path,
    *,
    members: tuple[tuple[str, bytes], ...],
    strip_prefix: str = "",
    waf_pack: RulePack | None = None,
    max_file_bytes: int = MAX_CORPUS_FILE_BYTES,
) -> BenignScan:
    """Scan the benign corpus with an explicit **member set**, not a directory.

    This is the measurement the builder records in the manifest's ``qa`` block and
    the one the QA gate re-runs, so both necessarily describe the same rules
    (H0 §2b D5). It differs from :func:`measure_benign_corpus` only in *where the
    rules come from*: here they are the exact ``(member name, content)`` pairs
    that ship, compiled with :class:`~pillar_hub.collect.rules.compile_check.MemberEngine`.

    Compiling a member set cannot suffer the "flat directory has no top-level
    ``.yar`` files" failure that an extract-then-glob approach has with a
    structured layout: the members are the unit, so a nested member is a rule like
    any other.

    Args:
        corpus_dir: Directory of benign samples.
        members: ``(member name, content)`` exactly as they will ship.
        strip_prefix: A leading component to drop before deriving namespaces.
        waf_pack: Candidate WAF rules, evaluated for evidence only.
        max_file_bytes: Files larger than this are skipped.

    Returns:
        A :class:`BenignScan`; ``malicious_verdicts > 0`` must fail the gate.
    """
    corpus_dir = Path(corpus_dir)
    files = _corpus_files(corpus_dir) if corpus_dir.is_dir() else []
    if not files:
        log.warning("benign corpus %s is empty or missing", corpus_dir)
        return BenignScan(files=0, malicious_verdicts=0, waf_hits=0, details=[])

    engine = MemberEngine(members=members, strip_prefix=strip_prefix)
    waf_engine = RuleEngine(waf_pack) if waf_pack is not None else None
    malicious = 0
    waf_hits = 0
    details: list[str] = []

    with tempfile.TemporaryDirectory(prefix="pillar-qa-cache-") as tmp:
        cache = IntelCache(Path(tmp) / "empty.db")
        try:
            scanner = Scanner(cache=cache, yara_engine=engine)  # type: ignore[arg-type]
            for path in files:
                try:
                    if path.stat().st_size > max_file_bytes:
                        details.append(f"{path.name}: skipped, larger than {max_file_bytes} bytes")
                        continue
                except OSError as exc:  # pragma: no cover - racing delete
                    details.append(f"{path.name}: unreadable ({exc})")
                    continue

                try:
                    result = scanner.scan_file(path)
                except Exception as exc:  # pragma: no cover - engine boundaries
                    malicious += 1
                    details.append(f"{path.name}: scan failed ({exc})")
                    continue
                if result.verdict == Verdict.MALICIOUS:
                    malicious += 1
                    details.append(
                        f"{path.name}: MALICIOUS ({'; '.join(result.reasons) or 'no reason given'})"
                    )

                # Second look: scan the bytes as data, independent of the path.
                try:
                    payload = path.read_bytes()
                except OSError as exc:  # pragma: no cover
                    details.append(f"{path.name}: unreadable ({exc})")
                    continue
                if engine.available:
                    data_matches = engine.scan_data(payload)
                    if data_matches and result.verdict != Verdict.MALICIOUS:
                        malicious += 1
                        details.append(
                            f"{path.name}: MALICIOUS by data scan "
                            f"({', '.join(m.rule for m in data_matches)})"
                        )

                if waf_engine is not None:
                    text = payload.decode("utf-8", errors="replace")
                    waf_hits += _count_waf_block_hits(waf_engine, text)
        finally:
            cache.close()

    return BenignScan(
        files=len(files),
        malicious_verdicts=malicious,
        waf_hits=waf_hits,
        details=details,
    )


def _count_waf_block_hits(engine: RuleEngine, text: str) -> int:
    """Count high-severity ``block`` WAF hits over the lines of one file."""
    count = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        for hit in engine.inspect({"q": line}):
            if hit.action == "block" and hit.severity == "high":
                count += 1
    return count


# --------------------------------------------------------------------------
# reading a built snapshot back
# --------------------------------------------------------------------------


def load_snapshot_result(path: Path) -> BuildResult:
    """Load a built (possibly unsigned) snapshot directory as a ``BuildResult``.

    The CLI's ``qa --snapshot PATH`` mode needs a :class:`~pillar_common.bundle.
    BuildResult` for a directory that was built by an earlier process, so the
    manifest is re-parsed through the frozen ``load_manifest`` and the part
    sizes are taken from it.

    Raises:
        bundle.BundleError: the directory has no manifest, or the manifest is
            invalid.
    """
    snapshot_dir = Path(path)
    manifest_path = snapshot_dir / bundle.MANIFEST_FILE
    if not manifest_path.is_file():
        raise bundle.BundleError(f"{snapshot_dir} has no {bundle.MANIFEST_FILE}")
    try:
        raw = manifest_path.read_bytes()
    except OSError as exc:
        raise bundle.BundleError(f"cannot read {manifest_path}: {exc}") from exc
    manifest = bundle.load_manifest(raw)
    return BuildResult(
        version=manifest.version,
        snapshot_dir=snapshot_dir,
        manifest=manifest,
        part_sizes={key: info.size for key, info in manifest.parts.items()},
    )


def extract_yara_pack_members(
    snapshot_dir: Path, part: PartInfo
) -> list[tuple[str, bytes]]:
    """Read the shipped YARA tar back as ``(member name, content)``.

    The member set is the unit QA verifies, rather than a directory it extracts
    into: a flat extraction of a structured pack finds no top-level ``.yar`` files
    and would report "0 rules compiled" on a full pack — the silent-zero failure
    (H0 §2b D5). Returning the members keeps the shipped bytes and the measured
    bytes identical.

    Only safe, HC-2-shaped members are accepted:

    * a member must be a **regular file** — no symlinks, hardlinks or devices;
    * its name must be an HC-2 member name: ``yara-rules/<path>`` or, for the
      legacy flat layout, a bare basename;
    * every path component must be non-empty and none may be ``.`` or ``..``, and
      the name may not be absolute, carry a drive letter or use a backslash.

    Caps on member count and uncompressed size mirror the client's extractor, so
    QA cannot be used to get a hostile archive past the build.

    Raises:
        ValueError: the archive contains a member that must never be shipped, or
            exceeds a cap.
        OSError: the part cannot be read or decompressed.
        tarfile.TarError: the decompressed payload is not a tar archive.
    """
    snapshot_dir = Path(snapshot_dir)
    raw = (snapshot_dir / part.file).read_bytes()
    payload = zstandard.ZstdDecompressor().decompress(raw, max_output_size=MAX_TAR_BYTES)
    members: list[tuple[str, bytes]] = []
    total = 0
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        found = archive.getmembers()
        if len(found) > MAX_TAR_MEMBERS:
            raise ValueError(
                f"yara archive has {len(found)} members, cap is {MAX_TAR_MEMBERS}"
            )
        for member in found:
            if member.isdir():
                continue
            if not member.isfile():
                raise ValueError(
                    f"yara archive member {member.name!r} is not a regular file"
                )
            name = _validate_member_name(member.name)
            total += member.size
            if total > MAX_TAR_UNCOMPRESSED_BYTES:
                raise ValueError(
                    f"yara archive exceeds {MAX_TAR_UNCOMPRESSED_BYTES} uncompressed bytes"
                )
            handle = archive.extractfile(member)
            if handle is None:  # pragma: no cover - isfile() implies a payload
                raise ValueError(f"yara archive member {name!r} has no payload")
            members.append((name, handle.read()))
    return members


def _validate_member_name(name: str) -> str:
    """Validate one archive member name and return it unchanged.

    Accepts both layouts: the structured HC-2 name (``yara-rules/<source>/<file>``)
    and the legacy flat basename. Everything dangerous is refused.

    Raises:
        ValueError: the name is not a safe member name.
    """
    if not name or name in {".", ".."}:
        raise ValueError(f"yara archive member {name!r} has an empty or dot name")
    if "\\" in name:
        raise ValueError(f"yara archive member {name!r} uses a backslash")
    if name.startswith("/"):
        raise ValueError(f"yara archive member {name!r} is an absolute path")
    if re.match(r"^[A-Za-z]:", name):
        raise ValueError(f"yara archive member {name!r} starts with a drive letter")
    components = name.split("/")
    if any(component in {"", ".", ".."} for component in components):
        raise ValueError(
            f"yara archive member {name!r} has an empty, '.' or '..' component"
        )

    structured = name.startswith(YARA_PREFIX)
    relative = name[len(YARA_PREFIX) :] if structured else name
    if not relative:
        raise ValueError(f"yara archive member {name!r} is the prefix itself")
    allowed_metadata = {YARA_INDEX_NAME, YARA_NOTICE_NAME}
    if relative in allowed_metadata:
        return name
    if not relative.lower().endswith((".yar", ".yara")):
        raise ValueError(
            f"yara archive member {name!r} is neither a rule file nor "
            f"one of {sorted(allowed_metadata)}"
        )
    if structured:
        # HC-2: "yara-rules/<source_id>/<path>"; a rule directly under the prefix
        # would have no source, and the client derives its namespace from it.
        if "/" not in relative:
            raise ValueError(
                f"yara archive member {name!r} is not <source_id>/<path> under "
                f"{YARA_PREFIX!r}"
            )
        source_id = relative.split("/", 1)[0]
        if not re.match(r"^[a-z0-9-]+$", source_id):
            raise ValueError(
                f"yara archive member {name!r} has an invalid source id {source_id!r}"
            )
    return name


def extract_yara_pack(snapshot_dir: Path, part: PartInfo, target_dir: Path) -> int:
    """Extract the shipped YARA tar into ``target_dir``; return the file count.

    Kept for backward compatibility with callers that genuinely want files on
    disk. It preserves the ``yara-rules/``-relative path for a structured pack, so
    nested members land nested — flattening them here would reintroduce the
    silent-zero bug this module exists to avoid.

    Prefer :func:`extract_yara_pack_members`, which works on the member set and
    cannot be defeated by a layout change.

    Raises:
        ValueError: the archive contains a member that must never be shipped.
        OSError: the part cannot be read or decompressed.
        tarfile.TarError: the decompressed payload is not a tar archive.
    """
    target_dir = Path(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    members = extract_yara_pack_members(snapshot_dir, part)
    root = target_dir.resolve()
    written = 0
    for name, data in members:
        relative = name[len(YARA_PREFIX) :] if name.startswith(YARA_PREFIX) else name
        destination = (target_dir / relative).resolve()
        # Compare resolved paths, not strings: the only way a member could escape
        # is through a component this already rejected, so this is a belt-and-
        # braces check against a future validation change.
        if not str(destination).startswith(str(root) + "\\") and not str(
            destination
        ).startswith(str(root) + "/"):
            raise ValueError(f"yara archive member {name!r} would escape the extract root")
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        written += 1
    return written


# --------------------------------------------------------------------------
# previous snapshot and published-version discovery
# --------------------------------------------------------------------------


def _manifest_versions_around(snapshot_dir: Path) -> list[tuple[int, Manifest]]:
    """Load every *other* sibling snapshot's manifest, newest version first.

    Sibling directories are read through ``bundle.load_manifest`` rather than by
    parsing the directory name, so the version comes from the validated manifest
    (the timestamp part of the name is cosmetic, §1.1).

    The candidate's own directory is skipped by path identity: comparing a
    snapshot against itself would make check 6 fail for a perfectly good build.
    """
    snapshot = Path(snapshot_dir).resolve()
    parent = snapshot.parent
    if not parent.is_dir():
        return []
    found: list[tuple[int, Manifest]] = []
    for entry in sorted(parent.iterdir()):
        if not entry.is_dir():
            continue
        try:
            if entry.resolve() == snapshot:
                continue
        except OSError:  # pragma: no cover - defensive
            continue
        manifest_path = entry / bundle.MANIFEST_FILE
        if not manifest_path.is_file():
            continue
        try:
            manifest = bundle.load_manifest(manifest_path.read_bytes())
        except bundle.BundleError as exc:
            log.warning("ignoring unreadable snapshot %s: %s", entry, exc)
            continue
        found.append((manifest.version, manifest))
    return sorted(found, key=lambda item: item[0], reverse=True)


def _published_version(settings: HubSettings, channel: str) -> int | None:
    """Read ``channels/<channel>.json`` from the web root, when present.

    The pointer is H3's artifact (CONTRACT §7); reading it here only lets the
    version check notice that a version is already published, which is what
    check 6 exists to prevent. A missing or malformed pointer is not an error:
    a hub that has never published has none.
    """
    pointer = Path(settings.web_root) / "channels" / f"{channel}.json"
    try:
        raw = json.loads(pointer.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(raw, dict):
        return None
    latest = raw.get("latest")
    if isinstance(latest, bool) or not isinstance(latest, int):
        return None
    return latest


# --------------------------------------------------------------------------
# the gate
# --------------------------------------------------------------------------


class QaGate:
    """Run the six mandatory checks against a built snapshot.

    The gate never signs and never needs the private key: it runs on the
    unsigned output precisely so a bad snapshot is refused *before* the key
    touches it (CONTRACT §4).

    Args:
        settings: Hub settings (corpus path, thresholds, web root).
        corpus_dir: Override for the benign corpus directory.
        previous: The snapshot this one supersedes. When omitted, the highest
            lower version already present next to the candidate is used, so
            ``qa --snapshot`` still compares against reality.
    """

    def __init__(
        self,
        settings: HubSettings,
        *,
        corpus_dir: Path | None = None,
        previous: BuildResult | None = None,
    ) -> None:
        self._settings = settings
        self._corpus_dir = corpus_dir
        self._previous = previous
        #: The corpus measurement from the current run, so check 3 can compare the
        #: manifest's own claim against it (H0 §2b D5). Reset at the top of each
        #: ``check()`` call.
        self._last_corpus_scan: BenignScan | None = None

    # -- public API --------------------------------------------------------

    def check(self, result: BuildResult) -> QaReport:
        """Run every check and return the report; ``ok`` gates publication.

        Order matters: the YARA member set is read **once**, and the corpus is
        measured against that same set before check 3 compares the manifest's
        claims. Reading the archive twice (or measuring the corpus from somewhere
        else) is exactly how the builder and the gate came to disagree.
        """
        failures: list[str] = []
        checks: dict[str, str] = {}
        self._last_corpus_scan = None

        parts_ok, waf_lines = self._check_parts(result, failures, checks)
        self._check_waf(result, parts_ok, waf_lines, failures, checks)

        members: tuple[tuple[str, bytes], ...] = ()
        members_ok = False
        if parts_ok:
            part = result.manifest.parts.get("yara-rules")
            if part is not None:
                try:
                    members = tuple(
                        extract_yara_pack_members(Path(result.snapshot_dir), part)
                    )
                    members_ok = True
                except (ValueError, OSError, tarfile.TarError) as exc:
                    failures.append(f"{CHECK_YARA}: cannot read the shipped yara archive: {exc}")

        corpus = self._corpus_dir or resolve_benign_corpus(self._settings)
        scan = self._check_corpus(
            result, corpus, parts_ok and members_ok, failures, checks, members=members
        )
        self._last_corpus_scan = scan

        self._check_yara(result, parts_ok, failures, checks, members=members)

        previous = self._resolve_previous(result)
        self._check_delta(result, previous, failures, checks)
        self._check_version(result, previous, failures, checks)

        return QaReport(
            ok=not failures,
            failures=failures,
            checks=checks,
            benign_corpus_files=scan.files,
            benign_malicious_verdicts=scan.malicious_verdicts,
        )

    # -- check 1: part integrity ------------------------------------------

    def _check_parts(
        self, result: BuildResult, failures: list[str], checks: dict[str, str]
    ) -> tuple[bool, dict[str, list[str]]]:
        """Verify every part on disk and parse the JSON artifacts.

        Returns ``(ok, artifact_lines)`` where ``artifact_lines`` maps the WAF
        part keys to their raw text lines, so check 2 does not re-read them.
        """
        snapshot_dir = Path(result.snapshot_dir)
        problems: list[str] = []
        artifact_lines: dict[str, list[str]] = {}

        if not snapshot_dir.is_dir():
            problems.append(f"snapshot directory {snapshot_dir} does not exist")
        for key, info in sorted(result.manifest.parts.items()):
            path = snapshot_dir / info.file
            if not path.is_file():
                problems.append(f"part {key!r} is missing ({info.file})")
                continue
            size = path.stat().st_size
            if size != info.size:
                problems.append(
                    f"part {key!r} size is {size}, manifest says {info.size}"
                )
                continue
            digest = bundle.sha256_file(path)
            if digest != info.sha256:
                problems.append(
                    f"part {key!r} sha256 is {digest}, manifest says {info.sha256}"
                )
                continue

            if key in {"waf-rules", "waf-rules-c"}:
                try:
                    artifact_lines[key] = path.read_text(encoding="utf-8").splitlines()
                except (OSError, UnicodeDecodeError) as exc:
                    problems.append(f"part {key!r} is not readable UTF-8 text: {exc}")
            elif key == "ml-supervised":
                try:
                    payload = json.loads(path.read_bytes().decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    problems.append(f"part 'ml-supervised' is not valid JSON: {exc}")
                else:
                    if not isinstance(payload, dict):
                        problems.append("part 'ml-supervised' must be a JSON object")
                    else:
                        try:
                            SupervisedModel.load(path)
                        except Exception as exc:  # ModelFormatError, OSError
                            problems.append(
                                f"part 'ml-supervised' does not load as a supervised "
                                f"model: {exc}"
                            )

        # waf-rules.json must load through the *client's* loader.
        waf_path = snapshot_dir / _part_file(result, "waf-rules")
        if waf_path.is_file():
            try:
                RulePack.load(waf_path)
            except Exception as exc:  # RulePackError and any re.error
                problems.append(f"waf-rules.json does not load as a RulePack: {exc}")

        note = f"{len(result.manifest.parts)} parts verified against the manifest"
        _record(checks, failed=problems, name=CHECK_PARTS, note=note)
        failures.extend(f"{CHECK_PARTS}: {problem}" for problem in problems)
        return not problems, artifact_lines

    # -- check 2: WAF rules ------------------------------------------------

    def _check_waf(
        self,
        result: BuildResult,
        parts_ok: bool,
        artifact_lines: dict[str, list[str]],
        failures: list[str],
        checks: dict[str, str],
    ) -> None:
        """Prove both WAF artifacts describe the same, representable rule set."""
        problems: list[str] = []
        snapshot_dir = Path(result.snapshot_dir)
        json_path = snapshot_dir / _part_file(result, "waf-rules")
        txt_path = snapshot_dir / _part_file(result, "waf-rules-c")

        if not parts_ok:
            problems.append("skipped: part integrity failed, artifacts are not trustworthy")
        elif not json_path.is_file() or not txt_path.is_file():
            problems.append("one of the WAF artifacts is missing from the snapshot")
        else:
            try:
                pack = RulePack.load(json_path)
            except Exception as exc:
                problems.append(f"waf-rules.json does not load: {exc}")
                pack = None

            if pack is not None:
                txt = txt_path.read_text(encoding="utf-8")
                # The mechanical proof the two artifacts say the same thing.
                problems.extend(equivalence_report(pack, txt))

                # Every generated line must survive the C parser's field rules,
                # and every pattern must be representable for PCRE2.
                line_ids: set[str] = set()
                for number, line in enumerate(txt.splitlines(), start=1):
                    if not line.strip() or line.lstrip().startswith("#"):
                        continue
                    try:
                        parsed = parse_c_line(line)
                    except ConversionError as exc:
                        problems.append(f"generated line {number}: {exc}")
                        continue
                    if parsed.rule_id in line_ids:
                        problems.append(
                            f"generated line {number}: duplicate rule id {parsed.rule_id!r}"
                        )
                    line_ids.add(parsed.rule_id)
                    for problem in pcre2_subset_problems(parsed.pattern):
                        problems.append(
                            f"rule {parsed.rule_id!r}: not representable for PCRE2: "
                            f"{problem}"
                        )

                # The JSON side compiles under Python `re` inside RulePack.load;
                # re-state it per rule so a failure names the rule.
                for rule in pack.rules:
                    try:
                        re.compile(rule.pattern.pattern)
                    except re.error as exc:  # pragma: no cover - load() already did
                        problems.append(f"rule {rule.id!r} does not compile under re: {exc}")

                note = (
                    f"{len(pack.rules)} rules, {len(line_ids)} generated lines; "
                    "PCRE2 side is a syntax-subset check (no PCRE2 binding here), "
                    "real compilation is covered by waf/ext/tests/*.phpt"
                )
                _record(checks, failed=problems, name=CHECK_WAF, note=note)
                failures.extend(f"{CHECK_WAF}: {problem}" for problem in problems)
                return

        _record(checks, failed=problems, name=CHECK_WAF)
        failures.extend(f"{CHECK_WAF}: {problem}" for problem in problems)

    # -- check 3: YARA pack ------------------------------------------------

    def _check_yara(
        self,
        result: BuildResult,
        parts_ok: bool,
        failures: list[str],
        checks: dict[str, str],
        *,
        members: tuple[tuple[str, bytes], ...] = (),
    ) -> None:
        """Compile the shipped member set and cross-check the manifest's claims."""
        problems: list[str] = []
        note = ""

        if not parts_ok:
            problems.append("skipped: part integrity failed, the archive is not trustworthy")
        else:
            engine = self._check_yara_members(result, members, problems)
            note = self._yara_note(members, engine)

        _record(checks, failed=problems, name=CHECK_YARA, note=note)
        failures.extend(f"{CHECK_YARA}: {problem}" for problem in problems)

    def _check_yara_members(
        self,
        result: BuildResult,
        members: tuple[tuple[str, bytes], ...],
        problems: list[str],
    ) -> MemberEngine:
        """Compile the shipped member set and cross-check the manifest's claims.

        Compilation is explicit and namespaced via
        :class:`~pillar_hub.collect.rules.compile_check.MemberEngine`, never a
        flat extraction fed to a directory-globbing engine: with a structured
        (HC-2) pack the latter finds zero top-level ``.yar`` files and a full pack
        measures as empty. That is the silent-zero path and this is the fix.

        Checks performed here, in order:

        * **D** — a structured pack must carry ``INDEX.json`` (HC-2 makes it part of
          the layout).
        * **step 5 gate 1** — every file the index names must exist in the archive
          with a matching ``sha256``, and every rule member must be named by the
          index. An index that describes a different rule set than the one shipped
          is the same defect class as the manifest lying: the client trusts it.
        * **step 5 gate 2** — every shipped file compiles.
        * **step 5 gate 5** — no rule name is defined by more than one file, which
          is what makes a client's cross-file bisect silently drop half the pack.
        """
        structured = any(name.startswith(YARA_PREFIX) for name, _data in members)
        rule_members = [
            name
            for name, _data in members
            if name.lower().endswith((".yar", ".yara"))
        ]

        # D — a structured pack must carry its index (HC-2 makes it part of the
        # layout). Rules without one cannot be attributed, tiered or licensed.
        if structured:
            contents = dict(members)
            raw_index = contents.get(YARA_PREFIX + YARA_INDEX_NAME)
            if raw_index is None:
                problems.append(
                    "the shipped yara archive carries rule files but no "
                    f"{YARA_PREFIX}{YARA_INDEX_NAME}; a structured bundle must ship "
                    "its index (HC-2/HC-3)"
                )
            else:
                self._check_index_matches_members(raw_index, members, problems)

        engine = MemberEngine(
            members=members, strip_prefix=YARA_PREFIX if structured else ""
        )
        if engine.unavailable:
            # Fail closed: without yara-python nothing proves the pack compiles,
            # and "0 skipped" would be a fiction.
            problems.append(
                "yara-python is not installed, so the YARA pack cannot be compiled "
                "(the gate will not report an unverified pack as passing)"
            )
            return engine

        compiled = engine.rule_count
        skipped = engine.skipped_count
        total = compiled + skipped
        ratio = (skipped / total) if total else 0.0
        limit = self._settings.qa_max_skipped_rule_ratio
        if ratio > limit:
            problems.append(
                f"{skipped}/{total} rule files were skipped ({ratio:.0%}), "
                f"limit is {limit:.0%}"
            )

        # C — hard fail when the pack has rules but nothing compiled. An empty
        # pack legitimately compiles zero; a pack with rules that compiles zero
        # is a bug in the pipeline, not a pass.
        if rule_members and compiled == 0:
            problems.append(
                f"the shipped archive carries {len(rule_members)} rule files but not "
                "one compiled; a pack that compiles nothing must never pass as measured"
            )

        # Step 5 gate 5 — duplicate rule names are REPORTED; only a real
        # cross-namespace compile conflict fails (see the method's docstring).
        duplicate_notes = self._check_duplicate_rule_names(result, members, problems)
        if duplicate_notes:
            for line in duplicate_notes[:MAX_REPORTED_PROBLEMS]:
                log.warning("yara: duplicate rule name across namespaces: %s", line)

        # D5 — compare EVERY self-reported qa value against this independent
        # measurement. Comparing only rule_count is what let live v5 publish
        # benign_malicious_verdicts: 3 while QA measured 0.
        expected: dict[str, int] = {
            "rule_count": compiled,
            "skipped_count": skipped,
        }
        # The benign-corpus counters are comparable only when QA measured the same
        # corpus the builder did. An explicit ``corpus_dir`` override (a test, or
        # an operator pointing the gate at a different corpus) is a deliberate
        # "measure something else", and the manifest legitimately describes the
        # *configured* corpus -- so comparing them would be comparing two
        # measurements of different inputs.
        corpus_scan = self._last_corpus_scan
        if corpus_scan is not None and self._corpus_dir is None:
            expected["benign_corpus_files"] = corpus_scan.files
            expected["benign_malicious_verdicts"] = corpus_scan.malicious_verdicts
        for key, measured in expected.items():
            claimed = result.manifest.qa.get(key)
            if claimed is None:
                continue
            if isinstance(claimed, bool) or not isinstance(claimed, int):
                problems.append(
                    f"manifest qa block {key} is {claimed!r}, not an integer"
                )
                continue
            if claimed != measured:
                problems.append(
                    f"manifest qa block claims {key}={claimed}, QA measures "
                    f"{measured}; the signed bytes do not describe the shipped bundle"
                )

        # A published snapshot with a benign-corpus hit must be impossible.
        claimed_hits = result.manifest.qa.get("benign_malicious_verdicts")
        if isinstance(claimed_hits, int) and not isinstance(claimed_hits, bool):
            if claimed_hits != 0:
                problems.append(
                    f"manifest qa block records benign_malicious_verdicts={claimed_hits}; "
                    "a snapshot whose own rules condemn benign files must not be signed"
                )
        return engine

    def _check_index_matches_members(
        self,
        raw_index: bytes,
        members: tuple[tuple[str, bytes], ...],
        problems: list[str],
    ) -> dict[str, object]:
        """Verify ``INDEX.json`` describes exactly the members that ship.

        Step 5 gate 1. The client parses this index to attribute a rule to a
        source, a tier and a licence, and it verifies each file's ``sha256`` as it
        loads. An index that names a file the archive does not carry — or carries a
        digest for different content — would make the client drop rules it should
        have kept, or trust attribution for rules it never received.

        Both directions are checked:

        * every ``files[].path`` in the index exists and its digest matches;
        * every rule member in the archive is named by the index (an unnamed rule
          ships with no attribution).

        Returns the parsed index (empty when unparseable) so later checks can use it.
        """
        try:
            document = json.loads(raw_index.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            problems.append(f"{YARA_PREFIX}{YARA_INDEX_NAME} is not valid JSON: {exc}")
            return {}
        if not isinstance(document, dict):
            problems.append(f"{YARA_PREFIX}{YARA_INDEX_NAME} is not a JSON object")
            return {}
        if document.get("index_schema") != 1:
            problems.append(
                f"{YARA_PREFIX}{YARA_INDEX_NAME} has index_schema "
                f"{document.get('index_schema')!r}, expected 1"
            )

        raw_sources = document.get("sources")
        if not isinstance(raw_sources, list) or not raw_sources:
            problems.append(f"{YARA_PREFIX}{YARA_INDEX_NAME} declares no sources")
            return document

        contents = dict(members)
        named: set[str] = set()
        for entry in raw_sources:
            if not isinstance(entry, dict):
                problems.append(f"{YARA_PREFIX}{YARA_INDEX_NAME} has a non-object source")
                continue
            source_id = entry.get("id")
            if not isinstance(source_id, str) or not source_id:
                problems.append(f"{YARA_PREFIX}{YARA_INDEX_NAME} has a source with no id")
                continue
            tier = entry.get("tier")
            if tier not in {"core", "extended"}:
                problems.append(
                    f"index source {source_id!r} has tier {tier!r}, expected core/extended"
                )
            files = entry.get("files")
            if not isinstance(files, list):
                problems.append(f"index source {source_id!r} has no files list")
                continue
            for item in files:
                if not isinstance(item, dict):
                    problems.append(f"index source {source_id!r} has a non-object file entry")
                    continue
                path = item.get("path")
                digest = item.get("sha256")
                if not isinstance(path, str) or not path:
                    problems.append(f"index source {source_id!r} has a file with no path")
                    continue
                if not path.startswith(f"{source_id}/"):
                    problems.append(
                        f"index path {path!r} is not under its source id {source_id!r}"
                    )
                member = YARA_PREFIX + path
                if member not in contents:
                    problems.append(
                        f"index names {path!r} but the archive does not carry it"
                    )
                    continue
                named.add(member)
                if not isinstance(digest, str) or len(digest) != 64:
                    problems.append(f"index entry {path!r} has no 64-hex sha256")
                    continue
                # ``hashlib`` directly, not ``bundle.sha256_file_bytes`` behind a
                # ``hasattr`` guard: that helper belongs to the frozen bundle API
                # and may not exist, and a feature-detected fallback here would
                # silently change which digest the gate compares.
                actual = hashlib.sha256(contents[member]).hexdigest()
                if actual != digest:
                    problems.append(
                        f"index sha256 for {path!r} is {digest}, the shipped file is "
                        f"{actual}; the index describes different content"
                    )

        # The other direction: a rule that ships without an index entry has no
        # attribution, and the client would treat it as an unknown source.
        for name, _data in members:
            if not name.lower().endswith((".yar", ".yara")):
                continue
            if name not in named:
                problems.append(
                    f"the archive carries {name!r} but the index does not name it"
                )

        return document

    def _check_duplicate_rule_names(
        self,
        result: BuildResult,
        members: tuple[tuple[str, bytes], ...],
        problems: list[str],
    ) -> list[str]:
        """Report duplicate rule names; fail only on a real compile conflict.

        **Reported, not failed.** The spec is explicit: Langkah 2's
        ``compile_check.py`` says *"Deteksi nama rule ganda lintas sumber dan
        laporkan (jangan ubah isi rule)"* — detect and report — and Langkah 5 gate 5
        fails only on a rule name that *causes a cross-namespace compile conflict*.

        Two files in **different** namespaces may define the same rule name without
        conflict: verified directly against ``yara.compile(filepaths=...)``, both
        rules compile and each match carries its own namespace. That is exactly what
        the per-source namespace (HC-5) exists to allow. This pack really does have
        one such case — ``malicious_PHP_code_snippet1`` in two ``pressidium`` files —
        and it is harmless.

        What is genuinely broken, and *does* fail:

        * two members resolving to the **same** client namespace (the extractor would
          overlay one file on the other with no log line);
        * a rule name duplicated **within one compile unit** (yara: "duplicated
          identifier"), which the compile bisect already surfaces as a skipped file.

        Returns the report lines, for the check note and the collect output.
        """
        reports: list[str] = []

        # 1. Same client namespace = real conflict, hard failure.
        engine = MemberEngine(members=members)
        for namespace, first, second in engine.namespace_collisions:
            problems.append(
                f"two shipped files resolve to the same client namespace {namespace!r} "
                f"({first!r} and {second!r}); the client's extractor would overlay one "
                "on the other, so this is a real conflict, not a duplicate rule name"
            )

        # 2. Duplicate rule names across DIFFERENT namespaces: report only.
        seen: dict[str, list[str]] = {}
        for name, data in members:
            if not name.lower().endswith((".yar", ".yara")):
                continue
            text = data.decode("utf-8", errors="replace")
            for rule_name in rule_names(text):
                seen.setdefault(rule_name, [])
                if name not in seen[rule_name]:
                    seen[rule_name].append(name)
        for rule_name in sorted(seen):
            where = seen[rule_name]
            if len(where) > 1:
                reports.append(
                    f"rule {rule_name!r} is defined in {len(where)} files: "
                    + ", ".join(where)
                    + " (different namespaces, so each stays independently matchable)"
                )
            elif len(where) == 1 and _declares_rule_twice(members, where[0], rule_name):
                problems.append(
                    f"file {where[0]!r} declares rule {rule_name!r} more than once; "
                    "yara rejects a duplicated identifier inside one compile unit"
                )
        return reports

    def _yara_note(
        self, members: tuple[tuple[str, bytes], ...], engine: MemberEngine | None = None
    ) -> str:
        """A short human-readable summary of the shipped pack for the CLI.

        Names the measured numbers (members, rule files, layout and, when
        available, how many compiled and were skipped): a check that reports
        "pass" without saying what it measured is the kind of claim this repo
        exists to avoid.
        """
        structured = any(name.startswith(YARA_PREFIX) for name, _data in members)
        rules = sum(1 for name, _d in members if name.lower().endswith((".yar", ".yara")))
        layout = "structured" if structured else "flat"
        base = f"{len(members)} members ({rules} rule files, {layout} layout)"
        if engine is None:
            return base
        return (
            f"{base}, {engine.rule_count} compiled, {engine.skipped_count} skipped"
        )

    # -- check 4: benign corpus -------------------------------------------

    def _check_corpus(
        self,
        result: BuildResult,
        corpus_dir: Path | None,
        parts_ok: bool,
        failures: list[str],
        checks: dict[str, str],
        *,
        members: tuple[tuple[str, bytes], ...] = (),
    ) -> BenignScan:
        """Scan the benign corpus with the shipped rules; any hit fails.

        The scan uses the **shipped member set** passed in by :meth:`check` (the
        same bytes :meth:`_check_yara` compiles and the same bytes the builder
        measured), not a re-extracted copy. Measuring a different rule set here is
        precisely the divergence that let live v5 publish
        ``benign_malicious_verdicts: 3`` (H0 §2b D5).
        """
        problems: list[str] = []
        scan = BenignScan(files=0, malicious_verdicts=0, waf_hits=0, details=[])

        if not parts_ok:
            problems.append("skipped: part integrity failed, the rules are not trustworthy")
        elif corpus_dir is None or not Path(corpus_dir).is_dir():
            problems.append(
                f"benign corpus {corpus_dir} is missing; the false-positive gate "
                "cannot run, and an unmeasured snapshot must not be signed"
            )
        else:
            # An empty pack is legitimate and is scanned anyway: ``MemberEngine``
            # falls back to the same built-in PHP/webshell pack the client compiles
            # when it has no external rules, so the measurement is real either way.
            structured = any(name.startswith(YARA_PREFIX) for name, _data in members)
            waf_pack = None
            try:
                waf_pack = RulePack.load(
                    Path(result.snapshot_dir) / _part_file(result, "waf-rules")
                )
            except Exception:  # RulePackError; check 1 already failed it
                waf_pack = None
            scan = measure_benign_corpus_members(
                Path(corpus_dir),
                members=members,
                strip_prefix=YARA_PREFIX if structured else "",
                waf_pack=waf_pack,
            )
            if scan.files == 0:
                problems.append(
                    f"benign corpus {corpus_dir} contains no scanable files; "
                    "an empty corpus cannot prove anything"
                )
            if scan.malicious_verdicts:
                problems.append(
                    f"{scan.malicious_verdicts} of {scan.files} benign corpus "
                    "files reached a MALICIOUS verdict"
                )
                problems.extend(scan.details[:MAX_REPORTED_PROBLEMS])

        note = (
            f"{scan.files} files scanned, {scan.malicious_verdicts} malicious verdicts, "
            f"{scan.waf_hits} high-severity WAF matches over file text (evidence only)"
        )
        _record(checks, failed=problems, name=CHECK_CORPUS, note=note)
        failures.extend(f"{CHECK_CORPUS}: {problem}" for problem in problems)
        return scan

    # -- check 5: size and item delta -------------------------------------

    def _resolve_previous(self, result: BuildResult) -> Manifest | None:
        """The manifest of the snapshot this one supersedes, if any."""
        if self._previous is not None:
            return self._previous.manifest
        for version, manifest in _manifest_versions_around(Path(result.snapshot_dir)):
            if version < result.version:
                return manifest
        return None

    def _drop_reason_applies(self, previous: Manifest) -> bool:
        """Whether an accepted rule drop is still the *intended*, new one.

        A permanently-engaged exemption is a hole: once
        ``PILLAR_HUB_QA_ACCEPT_RULE_DROP_REASON`` is set in the env, **every**
        later rule drop — including an accidental one from a truncated download —
        would be forgiven, and the operator who set it once would never be asked
        again. The flag is meant to explain one deliberate replacement, not to
        become a standing waiver.

        It is therefore bound to the transition it explains. The builder records
        the reason inside the manifest's signed ``qa`` block; if the snapshot
        being superseded already carries the same reason, then the drop it
        authorised has already happened, and it no longer explains a *new* drop.
        An operator who genuinely needs another one states a new reason, which is
        a deliberate act rather than an inherited default.

        Args:
            previous: The manifest of the snapshot the candidate supersedes.

        Returns:
            ``True`` when the reason in settings has not yet been acted on.
        """
        current = self._settings.qa_accept_rule_drop_reason.strip()
        if not current:
            return False
        recorded = previous.qa.get(RULE_DROP_REASON_KEY) if previous.qa else None
        if isinstance(recorded, str) and recorded.strip() == current:
            return False
        return True

    def _check_delta(
        self,
        result: BuildResult,
        previous: Manifest | None,
        failures: list[str],
        checks: dict[str, str],
    ) -> None:
        """Fail when a part shrank more than the configured ratio.

        A truncated upstream download is the failure this exists for: it does not
        break the build, it silently ships a blocklist with a fraction of the
        hashes. Both ``items`` and ``size`` are compared; a part that vanished
        entirely counts as a full drop.

        **One escape hatch, deliberately narrow** (H0 §2b D6): replacing the
        upstream YARAify pack with a curated PHP/WordPress rule set is a large,
        intended drop, and the spec asks for such a drop to be *explained* rather
        than merely refused. ``qa_accept_rule_drop_reason`` does that, and it is
        constrained on purpose:

        * it exempts the ``yara-rules`` part **only** — every other part is still
          held to the floor, so a truncated hash download is never forgiven;
        * the reason must be non-empty;
        * the reason is recorded in the signed ``qa`` block, so the exemption is
          part of what the client trusts, not a log line someone can edit away.
        """
        problems: list[str] = []
        note = ""
        if previous is None:
            note = "no previous snapshot to compare against"
        else:
            limit = self._settings.qa_max_item_drop_ratio
            reason = self._settings.qa_accept_rule_drop_reason.strip()
            # Accumulated across parts, then folded into the note at the end: the
            # old code overwrote the exemption note with a generic one, which
            # would have made an accepted drop invisible in the CLI output.
            accepted: list[str] = []
            for key, info in sorted(result.manifest.parts.items()):
                old = previous.parts.get(key)
                if old is None:
                    continue
                # A part is exempt only when a reason was supplied AND that part is
                # ``yara-rules`` AND it actually breaches the floor. Exempting
                # unconditionally would let a truncated yara part pass silently.
                breaches = any(
                    old_value > 0 and (old_value - new_value) / old_value > limit
                    for new_value, old_value in (
                        (info.items, old.items),
                        (info.size, old.size),
                    )
                )
                if key == "yara-rules" and reason and breaches and self._drop_reason_applies(previous):
                    accepted.append(f"{key}: {reason}")
                    continue
                for field_name, new_value, old_value in (
                    ("items", info.items, old.items),
                    ("size", info.size, old.size),
                ):
                    if old_value <= 0:
                        continue
                    drop = (old_value - new_value) / old_value
                    if drop > limit:
                        problems.append(
                            f"part {key!r} {field_name} dropped {drop:.0%} "
                            f"({old_value} -> {new_value}), limit is {limit:.0%}"
                        )
            for key in sorted(set(previous.parts) - set(result.manifest.parts)):
                old = previous.parts[key]
                if old.items > 0:
                    problems.append(
                        f"part {key!r} disappeared (was {old.items} items); "
                        "optional parts must not vanish silently"
                    )
            note = f"compared against version {previous.version}"
            if accepted:
                note += "; accepted drop with a stated reason: " + "; ".join(accepted)

        _record(checks, failed=problems, name=CHECK_DELTA, note=note)
        failures.extend(f"{CHECK_DELTA}: {problem}" for problem in problems)

    # -- check 6: version --------------------------------------------------

    def _check_version(
        self,
        result: BuildResult,
        previous: Manifest | None,
        failures: list[str],
        checks: dict[str, str],
    ) -> None:
        """The candidate version must be strictly greater than everything else."""
        problems: list[str] = []
        floor: int | None = None
        source = ""

        for version, _manifest in _manifest_versions_around(Path(result.snapshot_dir)):
            if version >= result.version:
                problems.append(
                    f"snapshot version {result.version} is not newer than version "
                    f"{version} already present in the build root"
                )
                continue
            floor = version if floor is None else max(floor, version)
            source = "the build root"

        if previous is not None:
            if result.version <= previous.version:
                problems.append(
                    f"snapshot version {result.version} is not strictly greater than "
                    f"version {previous.version} it supersedes"
                )
            floor = previous.version if floor is None else max(floor, previous.version)
            source = "the previous snapshot"

        published = _published_version(self._settings, result.manifest.channel)
        if published is not None:
            if result.version <= published:
                problems.append(
                    f"snapshot version {result.version} is not strictly greater than "
                    f"published version {published} on channel "
                    f"{result.manifest.channel!r}"
                )
            floor = published if floor is None else max(floor, published)
            source = "the published channel pointer"

        note = (
            f"version {result.version}, floor {floor} ({source})"
            if floor is not None
            else f"version {result.version}, nothing to supersede"
        )
        _record(checks, failed=problems, name=CHECK_VERSION, note=note)
        failures.extend(f"{CHECK_VERSION}: {problem}" for problem in problems)


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------


def _part_file(result: BuildResult, key: str) -> str:
    """The on-disk file name the manifest gives a part (falls back to the default).

    Reading the name from the manifest rather than hardcoding it keeps QA honest
    about what the manifest actually points at -- a manifest naming a different
    file is a real failure, and it is caught by check 1 rather than silently
    verifying the file QA assumed.
    """
    info = result.manifest.parts.get(key)
    if info is not None:
        return info.file
    return {
        "waf-rules": "waf-rules.json",
        "waf-rules-c": "waf-rules.txt",
        "yara-rules": "yara-rules.tar.zst",
        "ml-supervised": "ml-supervised.json",
    }.get(key, key)


def _declares_rule_twice(
    members: tuple[tuple[str, bytes], ...], name: str, rule_name: str
) -> bool:
    """Whether one file declares ``rule_name`` more than once.

    ``Members``/index are not convenience here: the caller already established that
    only one file defines this name, so a second declaration inside it is the one
    case yara itself rejects ("duplicated identifier").
    """
    for member, data in members:
        if member != name:
            continue
        text = data.decode("utf-8", errors="replace")
        return rule_names(text).count(rule_name) > 1
    return False


def _record(
    checks: dict[str, str],
    *,
    name: str,
    failed: list[str],
    note: str = "",
) -> None:
    """Store one check's outcome as ``"pass"`` or ``"fail: <reason>"``."""
    if failed:
        shown = failed[:MAX_REPORTED_PROBLEMS]
        extra = len(failed) - len(shown)
        text = "; ".join(shown)
        if extra > 0:
            text += f"; ... and {extra} more"
        checks[name] = f"fail: {text}"
    elif note:
        checks[name] = f"pass: {note}"
    else:
        checks[name] = "pass"


__all__ = [
    "CHECK_CORPUS",
    "CHECK_DELTA",
    "CHECK_PARTS",
    "CHECK_VERSION",
    "CHECK_WAF",
    "CHECK_YARA",
    "BenignScan",
    "QaGate",
    "QaReport",
    "extract_yara_pack",
    "load_snapshot_result",
    "measure_benign_corpus",
    "resolve_benign_corpus",
]
