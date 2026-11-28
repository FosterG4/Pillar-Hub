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
from pillar.intel.cache import IntelCache
from pillar.scanner.pipeline import Scanner, Verdict
from pillar.scanner.yara_engine import YaraEngine
from pillar.waf.ml.supervised import SupervisedModel
from pillar.waf.rules import RuleEngine, RulePack

from pillar_common import bundle
from pillar_common.bundle import BuildResult, Manifest, PartInfo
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
# locating the read-only Pillar data
# --------------------------------------------------------------------------


def pillar_repo_root() -> Path | None:
    """Locate the read-only Pillar checkout the hub imports its data from.

    The WAF JSON and the benign corpus live *outside* the ``pillar`` package
    (``waf/rules/``, ``tests/corpus/`` at the repo root), so the import location
    of the package is the reliable way to find them without inventing a second
    copy of the data or a machine-specific path.
    """
    try:
        import pillar
    except ImportError:  # pragma: no cover - pillar is an install prerequisite
        return None
    module_file = getattr(pillar, "__file__", None)
    if not module_file:
        return None
    return Path(module_file).resolve().parent.parent


def resolve_benign_corpus(settings: HubSettings) -> Path | None:
    """The configured benign corpus, else ``Pillar/tests/corpus/benign``."""
    configured = settings.qa_benign_corpus_dir
    if configured is not None:
        return Path(configured)
    root = pillar_repo_root()
    if root is None:
        return None
    candidate = root / "tests" / "corpus" / "benign"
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


def extract_yara_pack(snapshot_dir: Path, part: PartInfo, target_dir: Path) -> int:
    """Extract the shipped YARA tar into ``target_dir``; return the file count.

    The part is a **zstd-compressed tar**, and :mod:`tarfile` has no zstd
    support on this Python version, so the stream is decompressed first and the
    tar is read from memory (the pack is tens of megabytes at most, and the caps
    below bound it).

    The builder must never *create* a hostile archive (§11), so reading it back
    re-applies the client's rules instead of trusting the writer: absolute
    member names, ``..`` components, links and other non-regular members are
    refused, as are the member-count and uncompressed-size caps.

    Raises:
        ValueError: the archive contains a member that must never be shipped.
        OSError: the part cannot be read or decompressed.
        tarfile.TarError: the decompressed payload is not a tar archive.
    """
    snapshot_dir = Path(snapshot_dir)
    target_dir = Path(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    raw = (snapshot_dir / part.file).read_bytes()
    payload = zstandard.ZstdDecompressor().decompress(raw, max_output_size=MAX_TAR_BYTES)
    written = 0
    total = 0
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        members = archive.getmembers()
        if len(members) > MAX_TAR_MEMBERS:
            raise ValueError(
                f"yara archive has {len(members)} members, cap is {MAX_TAR_MEMBERS}"
            )
        for member in members:
            name = member.name
            if member.isdir():
                continue
            if not member.isfile():
                raise ValueError(f"yara archive member {name!r} is not a regular file")
            if "/" in name or "\\" in name or name in {"", ".", ".."}:
                raise ValueError(
                    f"yara archive member {name!r} is not a flat basename"
                )
            total += member.size
            if total > MAX_TAR_UNCOMPRESSED_BYTES:
                raise ValueError(
                    f"yara archive exceeds {MAX_TAR_UNCOMPRESSED_BYTES} uncompressed bytes"
                )
            handle = archive.extractfile(member)
            if handle is None:  # pragma: no cover - isfile() above implies a payload
                raise ValueError(f"yara archive member {name!r} has no payload")
            (target_dir / name).write_bytes(handle.read())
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

    # -- public API --------------------------------------------------------

    def check(self, result: BuildResult) -> QaReport:
        """Run every check and return the report; ``ok`` gates publication."""
        failures: list[str] = []
        checks: dict[str, str] = {}

        parts_ok, waf_lines = self._check_parts(result, failures, checks)
        self._check_waf(result, parts_ok, waf_lines, failures, checks)
        self._check_yara(result, parts_ok, failures, checks)

        corpus = self._corpus_dir or resolve_benign_corpus(self._settings)
        scan = self._check_corpus(result, corpus, parts_ok, failures, checks)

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
    ) -> None:
        """Extract the shipped tar, compile it, and compare the skip ratio."""
        problems: list[str] = []
        note = ""

        if not parts_ok:
            problems.append("skipped: part integrity failed, the archive is not trustworthy")
        else:
            part = result.manifest.parts.get("yara-rules")
            if part is None:  # pragma: no cover - required part, schema enforces it
                problems.append("manifest has no 'yara-rules' part")
            else:
                with tempfile.TemporaryDirectory(prefix="pillar-qa-yara-") as tmp:
                    try:
                        extracted = extract_yara_pack(
                            Path(result.snapshot_dir), part, Path(tmp)
                        )
                    except (ValueError, OSError, tarfile.TarError) as exc:
                        problems.append(f"cannot read the shipped yara archive: {exc}")
                        extracted = 0

                    if not problems:
                        engine = YaraEngine(Path(tmp))
                        if not engine.available:
                            # Fail closed: without yara-python nothing proves the
                            # pack compiles, and "0 skipped" would be a fiction.
                            problems.append(
                                "yara-python is not installed, so the YARA pack "
                                "cannot be compiled; install the 'pillar' extra "
                                "(the gate will not report an unverified pack as passing)"
                            )
                        else:
                            compiled = engine.rule_count
                            skipped = engine.skipped_count
                            total = compiled + skipped
                            ratio = (skipped / total) if total else 0.0
                            limit = self._settings.qa_max_skipped_rule_ratio
                            if ratio > limit:
                                problems.append(
                                    f"{skipped}/{total} rule files were skipped "
                                    f"({ratio:.0%}), limit is {limit:.0%}"
                                )
                            note = (
                                f"{extracted} rule files in the archive, "
                                f"{compiled} compiled, {skipped} skipped"
                            )
                            claimed = result.manifest.qa.get("rule_count")
                            if isinstance(claimed, int) and not isinstance(claimed, bool):
                                if claimed != compiled:
                                    problems.append(
                                        f"manifest qa block claims rule_count={claimed}, "
                                        f"the shipped archive compiles {compiled}; "
                                        "rules were lost between build and QA"
                                    )

        _record(checks, failed=problems, name=CHECK_YARA, note=note)
        failures.extend(f"{CHECK_YARA}: {problem}" for problem in problems)

    # -- check 4: benign corpus -------------------------------------------

    def _check_corpus(
        self,
        result: BuildResult,
        corpus_dir: Path | None,
        parts_ok: bool,
        failures: list[str],
        checks: dict[str, str],
    ) -> BenignScan:
        """Scan the benign corpus with the candidate rules; any hit fails."""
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
            with tempfile.TemporaryDirectory(prefix="pillar-qa-yara-") as tmp:
                rules_dir = Path(tmp)
                try:
                    part = result.manifest.parts.get("yara-rules")
                    if part is not None:
                        extract_yara_pack(Path(result.snapshot_dir), part, rules_dir)
                except (ValueError, OSError, tarfile.TarError) as exc:
                    problems.append(f"cannot read the shipped yara archive: {exc}")

                if not problems:
                    waf_pack = None
                    try:
                        waf_pack = RulePack.load(
                            Path(result.snapshot_dir) / _part_file(result, "waf-rules")
                        )
                    except Exception:  # RulePackError; check 1 already failed it
                        waf_pack = None
                    scan = measure_benign_corpus(
                        Path(corpus_dir), yara_rules_dir=rules_dir, waf_pack=waf_pack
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
        """
        problems: list[str] = []
        note = ""
        if previous is None:
            note = "no previous snapshot to compare against"
        else:
            limit = self._settings.qa_max_item_drop_ratio
            for key, info in sorted(result.manifest.parts.items()):
                old = previous.parts.get(key)
                if old is None:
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
    "pillar_repo_root",
    "resolve_benign_corpus",
]
