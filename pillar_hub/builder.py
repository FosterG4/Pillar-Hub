"""Build a detection snapshot from the hub cache, the rules and the ML model.

The builder is the part of the hub that turns *state* into an immutable bundle:
one directory named ``v{version:06d}-{created_at}Z`` holding the hash blocklist,
the IOC stream, the YARA pack, both WAF artifacts and the supervised model, plus
the canonical ``manifest.json`` that describes them (``docs/CONTRACT.md`` §1, §3).

Two properties shape the whole module:

**Determinism (spec §8).** Building twice from the same cache, rules and model
must produce byte-identical *part* files, so a rebuild after a failed publish
does not hand every client a different download for identical data. Every input
is sorted, a tar member carries ``mtime=0`` and no member name outside the
archive, and nothing stamps the build time into part content -- the only place a
wall-clock value appears is ``created_at``/``expires_at`` in the manifest, which
is not part of any part file.

**Provenance (spec §3.2).** The IOC stream keeps each indicator's *original*
source and source ref. Relabelling everything ``hub`` would erase which upstream
actually saw an indicator and would break the client's "feed health" view.

The snapshot is written to a staging directory inside the output root and only
renamed into place once every part and the manifest are on disk, so a crash
never leaves a directory that looks like a finished version. ``manifest.sig`` is
deliberately **not** written here: signing is a separate offline step (§1.4).
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import re
import sqlite3
import tarfile
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import zstandard

from pillar_common import bundle
from pillar_common.bundle import BuildResult, PartInfo
from pillar_hub import __version__ as HUB_VERSION
from pillar_hub._vendor.intel.cache import IntelCache
from pillar_hub._vendor.scanner.yara_engine import YaraEngine
from pillar_hub._vendor.waf.rules import RulePack, RulePackError, WafRule
from pillar_hub._vendor.waf.supervised import FORMAT_VERSION as MODEL_FORMAT_VERSION
from pillar_hub._vendor.waf.supervised import (
    MODEL_KIND,
    SupervisedModel,
    build_seed_model,
)
from pillar_hub.qa import (
    BenignScan,
    measure_benign_corpus,
    resolve_benign_corpus,
)
from pillar_hub.rules_convert import (
    ConversionError,
    dumps_rule_source,
    equivalence_report,
    render_txt,
)
from pillar_hub.settings import HubSettings

log = logging.getLogger(__name__)

#: ``zstd`` level for every part. Fixed on purpose: the level is part of the
#: output format, so changing it changes every part hash for identical data.
ZSTD_LEVEL: Final = 10

#: Hash types the bundle carries, in the order they are documented.
HASH_TYPES: Final = ("sha256", "sha1", "md5")

#: Digest width in bytes per hash type; also the packed block width.
HASH_DIGEST_BYTES: Final[Mapping[str, int]] = {"sha256": 32, "sha1": 20, "md5": 16}

#: Indicator types that are blocklist hashes and therefore never IOCs.
HASH_ITYPES: Final = frozenset(HASH_TYPES)

#: Part key -> artifact file name. The closed set from CONTRACT §1.3.
PART_FILES: Final[Mapping[str, str]] = {
    "hashes.sha256": "hashes.sha256.bin.zst",
    "hashes.sha1": "hashes.sha1.bin.zst",
    "hashes.md5": "hashes.md5.bin.zst",
    "iocs": "iocs.jsonl.zst",
    "yara-rules": "yara-rules.tar.zst",
    "waf-rules": "waf-rules.json",
    "waf-rules-c": "waf-rules.txt",
    "ml-supervised": "ml-supervised.json",
}

#: Suffixes the client's ``YaraEngine`` globs, so the tar must carry both even
#: though CONTRACT §1.2 calls it "a flat tar of ``.yar`` files".
YARA_SUFFIXES: Final = frozenset({".yar", ".yara"})

#: Rule files that ship with the package.
DATA_DIR: Final = Path(__file__).resolve().parent / "data"
#: Upstream rules proven unsafe by the benign corpus, with the evidence.
DENYLIST_FILE: Final = DATA_DIR / "yara-rule-denylist.json"

#: Snapshot directory naming, mirrored from ``bundle.snapshot_dir_name``.
SNAPSHOT_DIR_RE: Final = re.compile(r"^v(\d{6,})-(\d{8}T\d{6}Z)$")


class BuilderError(bundle.BundleError):
    """The snapshot cannot be built: a missing input, or a refused overwrite.

    A bundle-level failure rather than an internal crash: the CLI maps it to a
    nonzero exit code and no snapshot is published. :class:`ConversionError`
    subclasses :class:`~pillar_common.bundle.BundleError` as well, so catching
    this hierarchy covers an unrepresentable WAF rule too.
    """


# --------------------------------------------------------------------------
# part content: hashes, IOCs, YARA, model
# --------------------------------------------------------------------------


def _compress(payload: bytes) -> bytes:
    """Compress a part deterministically with the fixed module-level level."""
    return zstandard.ZstdCompressor(level=ZSTD_LEVEL).compress(payload)


def compress_part(payload: bytes) -> bytes:
    """Public alias used by tests that need to inspect part framing."""
    return _compress(payload)


def pack_hash_block(values: Iterable[str], itype: str) -> bytes:
    """Pack hash values as sorted, deduplicated raw digest bytes.

    A blocklist is a *set*: order and duplicates cost bytes and make two
    logically identical lists hash differently, so both are removed here. Values
    are lowercased first because the client's lookup lowercases (a cache holding
    ``ABC...`` must not produce a block the client can never match), and
    malformed values are dropped with a warning -- an unparseable row cannot be
    represented in a fixed-width binary block. A mass drop is caught later by
    QA's item-count check against the previous snapshot.
    """
    if itype not in HASH_DIGEST_BYTES:
        raise BuilderError(f"unknown hash type {itype!r}")
    width = HASH_DIGEST_BYTES[itype]
    digests: set[bytes] = set()
    malformed = 0
    for raw in values:
        text = str(raw).strip().lower()
        if len(text) != width * 2:
            malformed += 1
            continue
        try:
            digests.add(bytes.fromhex(text))
        except ValueError:
            malformed += 1
    if malformed:
        log.warning("%s: dropped %d malformed values in the cache", itype, malformed)
    # ``bytes`` ordering is the hex ordering the client binary-searches.
    return b"".join(sorted(digests))


def indicator_rows(cache: IntelCache) -> list[tuple[str, str, str, str | None]]:
    """Read every non-hash indicator, sorted for a byte-stable IOC stream.

    ``IntelCache`` exposes no reader for indicators other than
    :meth:`IntelCache.hash_values`, so this goes through the connection the
    cache owns. That is a deliberate, narrow stopgap: H4 adds a client-side
    ``iter_indicators()`` API, and this query moves onto it then. It is
    read-only and never writes to the client-owned schema.

    Sorting by ``(itype, value, source, ref)`` also makes the stream stable when
    the cache inserts rows in a different order on two machines.
    """
    try:
        cursor = cache._conn.execute(  # noqa: SLF001 - see docstring
            """
            SELECT value, itype, source, source_ref
              FROM indicators
             WHERE itype NOT IN (?, ?, ?)
             ORDER BY itype, value, source, source_ref
            """,
            tuple(HASH_TYPES),
        )
        rows = cursor.fetchall()
    except sqlite3.Error as exc:  # pragma: no cover - schema is owned by Pillar
        raise BuilderError(f"cannot read indicators from the hub cache: {exc}") from exc

    seen: set[tuple[str, str, str]] = set()
    result: list[tuple[str, str, str, str | None]] = []
    for value, itype, source, source_ref in rows:
        key = (str(value), str(itype), str(source))
        if key in seen:
            continue
        seen.add(key)
        ref = None if source_ref is None else str(source_ref)
        result.append((key[0], key[1], key[2], ref))
    return result


def ioc_lines(
    rows: Sequence[tuple[str, str, str, str | None]],
) -> tuple[bytes, int]:
    """Serialize indicators as the ``{"v","t","s","r"}`` JSONL part.

    ``s``/``r`` carry the *original* provenance; an indicator with no source ref
    gets ``""`` so the line keeps a fixed shape the client can parse without
    null handling. The stream is newline-terminated per record and its key order
    is canonical, so the part is byte-identical across builds of the same cache.
    """
    chunks: list[str] = []
    for value, itype, source, source_ref in rows:
        record = {
            "v": value,
            "t": itype,
            "s": source,
            "r": "" if source_ref is None else source_ref,
        }
        chunks.append(
            json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        )
    if not chunks:
        return b"", 0
    return ("\n".join(chunks) + "\n").encode("utf-8"), len(chunks)


def load_rule_denylist(path: Path | None = None) -> dict[str, str]:
    """Read the upstream-rule denylist: ``{file name: reason}``.

    Public YARAify/YARAhub rules are not quality-controlled, and a YARA match is
    **strong evidence** on its own -- it reaches ``MALICIOUS`` without needing a
    second signal. A rule that matches ordinary web pages therefore quarantines
    benign files on every client at once, which is why the benign-corpus gate
    exists and why this denylist exists beside it.

    The order of remedies matters and is documented in the data file: fix the
    rule, fix the gate, or deny the rule here with evidence. Weakening the
    corpus check to make a build go green is not on that list.

    A missing or malformed file is a hard error rather than "deny nothing":
    silently shipping every upstream rule because a JSON typo broke the filter is
    exactly the failure this guards against.
    """
    target = Path(path) if path is not None else DENYLIST_FILE
    if not target.is_file():
        raise BuilderError(f"yara denylist is missing: {target}")
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BuilderError(f"cannot read yara denylist {target}: {exc}") from exc
    if not isinstance(raw, dict):
        raise BuilderError(f"yara denylist {target} must be a JSON object")
    entries = raw.get("denied")
    if not isinstance(entries, list):
        raise BuilderError(f"yara denylist {target} is missing a 'denied' list")

    denied: dict[str, str] = {}
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise BuilderError(f"yara denylist entry #{index} must be an object")
        name = entry.get("file")
        reason = entry.get("reason")
        if not isinstance(name, str) or not name:
            raise BuilderError(f"yara denylist entry #{index} is missing a 'file'")
        if not isinstance(reason, str) or not reason:
            raise BuilderError(
                f"yara denylist entry {name!r} must state a 'reason'; a rule may "
                "not be silently dropped"
            )
        denied[name] = reason
    return denied


def yara_members(
    rules_dir: Path, *, denied: Mapping[str, str] | None = None
) -> list[tuple[str, bytes]]:
    """Collect ``.yar``/``.yara`` files as ``(flat name, content)``, sorted.

    The archive is flat, exactly like the directory ``YaraEngine`` globs today.
    Paths are reduced to the basename, so a rule file nested by an operator (or
    by a future recursive extractor) can never smuggle an absolute path or a
    ``..`` member into a client's extraction -- the builder must not *create*
    the hostile archives the client defends against (§11). Duplicate basenames
    are dropped after the first (sorted) one, because a flat archive cannot hold
    two members with one name without one silently winning.

    ``denied`` maps a rule file name to the reason it must not ship; see
    :func:`load_rule_denylist`. Denied rules are skipped and logged, so a
    denylist entry that matches nothing is visible in the build output.
    """
    rules_dir = Path(rules_dir)
    if not rules_dir.is_dir():
        return []
    denylist = dict(denied or {})
    chosen: dict[str, bytes] = {}
    for path in sorted(rules_dir.rglob("*")):
        try:
            if not path.is_file() or path.is_symlink():
                continue
        except OSError:  # pragma: no cover - racing delete
            continue
        if path.suffix.lower() not in YARA_SUFFIXES:
            continue
        name = path.name
        if not name or name in {".", ".."} or "/" in name or "\\" in name:
            continue
        if name in denylist:
            log.warning("yara: denied upstream rule %s (%s)", name, denylist[name])
            continue
        if name in chosen:
            log.warning("yara: duplicate rule name %s, keeping the first", name)
            continue
        try:
            chosen[name] = path.read_bytes()
        except OSError as exc:
            log.warning("yara: cannot read %s (%s), skipped", path, exc)
    return sorted(chosen.items())


def build_yara_tar(
    rules_dir: Path, *, denied: Mapping[str, str] | None = None
) -> tuple[bytes, int]:
    """Build the flat, deterministic YARA tar and return ``(bytes, files)``.

    Every member is a regular file with ``mtime=0``, ``uid``/``gid`` 0 and empty
    owner names: a real timestamp or owner would make the part depend on when
    and as whom the hub ran, which is exactly the non-determinism §8 bans.
    """
    members = yara_members(rules_dir, denied=denied)
    buffer = io.BytesIO()
    # PAX carries long names deterministically; USTAR would raise on them.
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name, data in members:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.type = tarfile.REGTYPE
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue(), len(members)


def _compile_members(tar_payload: bytes) -> YaraEngine:
    """Compile the exact members that will ship, into a throwaway directory.

    The manifest records ``rule_count``/``skipped_count`` for the pack a client
    will actually load, so the measurement has to run against the filtered set --
    compiling the raw rules directory would count denied rules as shipped.
    """
    with tempfile.TemporaryDirectory(prefix="pillar-yara-build-") as tmp:
        root = Path(tmp)
        with tarfile.open(fileobj=io.BytesIO(tar_payload), mode="r") as archive:
            for member in archive.getmembers():
                if not member.isfile():
                    continue
                name = Path(member.name).name
                if not name or "/" in name or "\\" in name or name in {".", ".."}:
                    continue
                handle = archive.extractfile(member)
                if handle is None:
                    continue
                (root / name).write_bytes(handle.read())
        return YaraEngine(root)


def _meta_int(meta: Mapping[str, object], key: str) -> int:
    """Read an integer out of the model's free-form metadata.

    ``SupervisedModel.metadata`` is typed ``dict[str, object]`` because it comes
    from JSON, so every field needs narrowing. Zero on anything unexpected, which
    matches how the model's own loader treats a missing or malformed value.
    """
    value = meta.get(key)
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    return 0


def _meta_float(meta: Mapping[str, object], key: str) -> float:
    """Read a float out of the model's free-form metadata."""
    value = meta.get(key)
    if isinstance(value, bool):
        return 0.0
    if isinstance(value, (int, float)):
        return float(value)
    return 0.0


def _model_payload(model: SupervisedModel, *, trained_at: str | None) -> bytes:
    """Serialize a model exactly like ``SupervisedModel.save()`` does.

    ``save()`` is mirrored field for field on purpose: the artifact must load
    through ``SupervisedModel.load()`` on a client, and a second "hub JSON
    format" would be a silent compatibility break. ``save()`` does not return
    bytes, so this has to exist; it writes the same compact, sorted JSON.

    ``trained_at`` is passed explicitly because the seed model sets it from the
    wall clock. Stamping build time into a part file would make two builds of the
    same cache differ, so the seed model records ``null`` there instead
    (``load()`` accepts it) while an operator-supplied model keeps the training
    timestamp that is part of its input file.
    """
    meta = model.metadata
    metadata: dict[str, object] = {
        "trained_at": trained_at,
        "samples": _meta_int(meta, "samples"),
        "positives": _meta_int(meta, "positives"),
        "negatives": _meta_int(meta, "negatives"),
        "epochs": _meta_int(meta, "epochs"),
        "lr": _meta_float(meta, "lr"),
        "l2": _meta_float(meta, "l2"),
        "seed": _meta_int(meta, "seed"),
        "hash_dim": model.hash_dim,
    }
    payload: dict[str, object] = {
        "format_version": MODEL_FORMAT_VERSION,
        "kind": MODEL_KIND,
        "hash_dim": model.hash_dim,
        "bias": model.bias,
        "threshold": model.threshold,
        "weights": [[index, weight] for index, weight in sorted(model.weights.items())],
        "metadata": metadata,
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def supervised_model_bytes(path: Path | None) -> tuple[bytes, int]:
    """Return the ``ml-supervised.json`` part and its weight count.

    An operator-supplied model is loaded and re-serialized, not copied: the load
    proves the client will be able to read it, and the canonical re-serialization
    keeps the part byte-stable no matter how the file was formatted. Without a
    model, the deterministic seed model is trained here and shipped with a
    ``null`` training timestamp (see :func:`_model_payload`).
    """
    if path is not None:
        target = Path(path)
        if target.is_file():
            try:
                model = SupervisedModel.load(target)
            except Exception as exc:  # ModelFormatError, OSError
                raise BuilderError(
                    f"supervised model {target} is not loadable: {exc}"
                ) from exc
            trained_at = model.metadata["trained_at"]
            stamp = trained_at if isinstance(trained_at, str) else None
            return _model_payload(model, trained_at=stamp), len(model.weights)
        log.warning("ml model source %s is missing; shipping the seed model", target)

    seed = build_seed_model()
    return _model_payload(seed, trained_at=None), len(seed.weights)


# --------------------------------------------------------------------------
# WAF rule source resolution (single source -> both artifacts)
# --------------------------------------------------------------------------


def default_waf_source() -> Path | None:
    """The WAF rule pack vendored in this package.

    A copy of Pillar's ``waf/rules/builtin.json`` lives at
    ``pillar_hub/data/waf-rules.json`` so the hub needs no Pillar checkout on the
    server it runs on. ``pillar_hub/data/README.md`` records the provenance and
    when to refresh it.
    """
    candidate = DATA_DIR / "waf-rules.json"
    return candidate if candidate.is_file() else None


def _raw_rules(raw: Mapping[str, object]) -> list[object]:
    rules = raw.get("rules")
    return list(rules) if isinstance(rules, list) else []


def load_waf_source(source: Path) -> tuple[dict[str, object], RulePack]:
    """Load the WAF source, merging an operator directory if given one.

    The hub ships builtin.json unchanged, but an operator must be able to add
    local rules without forking Pillar. Since ``HubSettings`` (parent-owned) has
    a single ``waf_rules_source`` path, a **directory** at that path means
    "merge every ``*.json`` pack here": sorted by filename, later files add
    rules, and a duplicate rule id keeps the first occurrence so a local file can
    override nothing silently (``RulePackSet`` uses the same first-wins rule,
    which is what the client does at load time). Each file is validated on its
    own, so one broken pack fails the build instead of quietly contributing
    nothing.
    """
    source = Path(source)
    if source.is_dir():
        paths = sorted(source.glob("*.json"))
        if not paths:
            raise BuilderError(f"WAF rule directory {source} contains no *.json pack")
        merged_rules: list[object] = []
        packs: list[RulePack] = []
        seen: set[str] = set()
        for path in paths:
            try:
                pack = RulePack.load(path)
            except RulePackError as exc:
                raise BuilderError(f"WAF rule pack {path} is invalid: {exc}") from exc
            try:
                raw_pack = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise BuilderError(f"cannot read WAF rule pack {path}: {exc}") from exc
            if not isinstance(raw_pack, dict):
                raise BuilderError(f"WAF rule pack {path} must be a JSON object")
            kept: list[WafRule] = []
            for rule in pack.rules:
                if rule.id in seen:
                    log.warning("waf: duplicate rule id %s in %s ignored", rule.id, path)
                    continue
                seen.add(rule.id)
                kept.append(rule)
            id_to_entry = {
                str(entry.get("id")): entry
                for entry in _raw_rules(raw_pack)
                if isinstance(entry, dict)
            }
            merged_rules.extend(
                id_to_entry[rule.id] for rule in kept if rule.id in id_to_entry
            )
            packs.append(RulePack(name=pack.name, version=pack.version, rules=kept))
        merged_raw: dict[str, object] = {
            "name": packs[0].name,
            "version": packs[0].version,
            "rules": merged_rules,
        }
        merged_pack = RulePack(
            name=packs[0].name,
            version=packs[0].version,
            rules=[rule for pack in packs for rule in pack.rules],
        )
        return merged_raw, merged_pack

    try:
        raw = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise BuilderError(f"cannot read WAF rule source {source}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise BuilderError(f"invalid JSON in WAF rule source {source}: {exc}") from exc
    if not isinstance(raw, dict):
        raise BuilderError(f"WAF rule source {source} must be a JSON object")
    try:
        pack = RulePack.load(source)
    except RulePackError as exc:
        raise BuilderError(f"WAF rule source {source} is invalid: {exc}") from exc
    return raw, pack


# --------------------------------------------------------------------------
# on-disk layout helpers
# --------------------------------------------------------------------------


def _snapshots_root(output_root: Path) -> Path:
    return Path(output_root) / "snapshots"


def existing_versions(output_root: Path) -> list[int]:
    """Versions already present under ``<output_root>/snapshots``, ascending.

    The directory name is ``v{version:06d}-{timestamp}Z``; the timestamp is
    cosmetic (§1.1) and never parsed for ordering, so only the numeric part is
    used. Unparseable directory names are ignored rather than failing a build
    (an operator's stray backup directory must not block publishing).
    """
    root = _snapshots_root(output_root)
    if not root.is_dir():
        return []
    versions: list[int] = []
    for entry in root.iterdir():
        if not entry.is_dir():
            continue
        match = SNAPSHOT_DIR_RE.match(entry.name)
        if match is not None:
            versions.append(int(match.group(1)))
    return sorted(versions)


def _iso_utc(epoch_seconds: int) -> str:
    """Render a cache ``last_sync`` epoch as the manifest's ISO-8601 UTC form."""
    return datetime.fromtimestamp(epoch_seconds, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def sources_from_cache(cache: IntelCache) -> dict[str, str]:
    """Map each synced feed to the ISO timestamp of its data's ``last_sync``.

    A timestamp the platform cannot render (a corrupt or absurd epoch) drops
    that one feed rather than failing the build: ``sources`` is advisory
    metadata, and a hub that refuses to publish because of one malformed row is
    a denial of service on the update path.
    """
    sources: dict[str, str] = {}
    for feed, state in sorted(cache.sync_state().items()):
        last_sync = int(state[0])
        try:
            sources[str(feed)] = _iso_utc(last_sync)
        except (OverflowError, OSError, ValueError):
            log.warning("cache: unrenderable last_sync %r for feed %s", last_sync, feed)
    return sources


# --------------------------------------------------------------------------
# the builder
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class _Part:
    """One part staged in memory before it is written to the snapshot."""

    key: str
    payload: bytes
    items: int


class Builder:
    """Build a complete, unsigned snapshot directory from hub state.

    The builder never signs and never touches the web root: it writes under
    ``<output_root>/snapshots/`` and leaves the signing key completely alone
    (§1.4). That split is what lets the signing key stay offline.

    Args:
        settings: Hub settings (output root, TTL, WAF/YARA/model sources).
        cache: The hub-local ``IntelCache`` the collector filled.
    """

    def __init__(self, settings: HubSettings, cache: IntelCache) -> None:
        self._settings = settings
        self._cache = cache

    # -- public API --------------------------------------------------------

    def build(
        self,
        *,
        version: int,
        channel: str = "stable",
        output_root: Path | None = None,
    ) -> BuildResult:
        """Write a snapshot directory for ``version`` and return its result.

        The directory is assembled under a temporary name inside
        ``<output_root>/snapshots/`` and renamed into place only after every
        part and the manifest exist, so a concurrent reader (or the publisher)
        never sees a partially written version.

        Args:
            version: Monotonically increasing bundle version, ``>= 1``.
            channel: ``stable`` or ``canary``; recorded in the manifest.
            output_root: Defaults to ``settings.resolved_build_root``.

        Raises:
            BuilderError: the version already exists, an input is missing or
                invalid, or the manifest would be invalid.
        """
        if version < 1:
            raise BuilderError(f"version must be >= 1, got {version}")
        if channel not in bundle.CHANNELS:
            raise BuilderError(f"unknown channel {channel!r}")

        root = Path(output_root) if output_root is not None else self._settings.resolved_build_root
        snapshots = _snapshots_root(root)
        snapshots.mkdir(parents=True, exist_ok=True)

        present = existing_versions(root)
        if version in present:
            raise BuilderError(
                f"snapshot version {version} already exists under {snapshots}; "
                "refusing to overwrite an immutable version"
            )
        previous = max((v for v in present if v < version), default=None)

        created_at = datetime.now(UTC).replace(microsecond=0)
        expires_at = created_at + timedelta(hours=self._settings.snapshot_ttl_hours)
        dir_name = bundle.snapshot_dir_name(version, created_at)
        final_dir = snapshots / dir_name

        parts, qa_block = self._collect_parts()
        staging = snapshots / f".staging-{dir_name}"
        if staging.exists():  # pragma: no cover - only after a crashed build
            _remove_tree(staging)
        staging.mkdir(parents=True)

        try:
            infos: dict[str, PartInfo] = {}
            sizes: dict[str, int] = {}
            for part in parts:
                path = staging / PART_FILES[part.key]
                path.write_bytes(part.payload)
                sizes[part.key] = len(part.payload)
                infos[part.key] = PartInfo(
                    file=PART_FILES[part.key],
                    sha256=hashlib.sha256(part.payload).hexdigest(),
                    size=len(part.payload),
                    items=part.items,
                )

            manifest = bundle.build_manifest(
                version=version,
                created_at=created_at,
                expires_at=expires_at,
                channel=channel,
                min_client_version=self._settings.min_client_version,
                previous=previous,
                parts=infos,
                sources=sources_from_cache(self._cache),
                qa=qa_block,
            )
            # The manifest bytes are the only signed artifact (§1.4/§1.5), so it
            # is serialized through the one canonical writer.
            (staging / bundle.MANIFEST_FILE).write_bytes(bundle.dumps_manifest(manifest))
            os.replace(staging, final_dir)
        except BaseException:
            _remove_tree(staging)
            raise

        log.info(
            "built snapshot %s: %d parts, %d hashes, %d iocs",
            final_dir.name,
            len(infos),
            sum(1 for key in PART_FILES if key.startswith("hashes.") and key in sizes),
            infos["iocs"].items,
        )
        return BuildResult(
            version=version,
            snapshot_dir=final_dir,
            manifest=manifest,
            part_sizes=sizes,
        )

    # -- part collection ---------------------------------------------------

    def _collect_parts(self) -> tuple[list[_Part], dict[str, object]]:
        """Produce every part payload plus the manifest ``qa`` block.

        The ``qa`` block is written here, before signing, because the manifest is
        the only signed artifact: the benign-corpus measurement the QA gate must
        publish (§4 item 4) has to be *inside* the bytes the signature covers,
        otherwise the client is trusting an unauthenticated claim. QA later
        re-measures independently and refuses the snapshot if the manifest claim
        and its own measurement disagree.
        """
        parts: list[_Part] = []

        # 1. Hash blocklists. sha256 is required; sha1/md5 are optional and only
        #    shipped when the cache actually holds values for them.
        for itype in HASH_TYPES:
            payload = pack_hash_block(self._cache.hash_values(itype), itype)
            if itype != "sha256" and not payload:
                continue
            items = len(payload) // HASH_DIGEST_BYTES[itype]
            parts.append(
                _Part(key=f"hashes.{itype}", payload=_compress(payload), items=items)
            )

        # 2. IOC stream with original provenance.
        ioc_payload, ioc_items = ioc_lines(indicator_rows(self._cache))
        parts.append(_Part(key="iocs", payload=_compress(ioc_payload), items=ioc_items))

        # 3. YARA rules, flat and deterministic.
        #
        # The denylist is applied HERE, in the builder, so the denied rules never
        # enter the archive. That is the whole point: a broad upstream rule that
        # matches benign pages would otherwise ship to every client and quarantine
        # customer files, because a YARA match is strong evidence on its own.
        #
        # The engine that measures the pack is then built from the SAME filtered
        # members (not from the raw rules directory), so the QA count and the
        # shipped archive can never disagree.
        yara_dir = self._settings.resolved_yara_rules_dir
        denied = load_rule_denylist(self._settings.yara_rule_denylist)
        tar_payload, yara_files = build_yara_tar(yara_dir, denied=denied)
        parts.append(
            _Part(key="yara-rules", payload=_compress(tar_payload), items=yara_files)
        )
        # Measure the pack that actually ships: compile the FILTERED members, not
        # the raw rules directory, so the manifest's rule_count can never claim a
        # rule that the denylist removed.
        yara_engine = _compile_members(tar_payload)

        # 4. WAF rules: one JSON source, both artifacts generated from it.
        raw_pack, pack = self._waf_pack()
        try:
            json_bytes = dumps_rule_source(raw_pack)
            txt = render_txt(pack)
        except ConversionError as exc:
            # A rule the line format cannot carry would be skipped fail-open by
            # the C extension, so it must refuse the whole snapshot instead.
            raise BuilderError(f"WAF rules cannot be converted: {exc}") from exc
        problems = equivalence_report(pack, txt)
        if problems:  # pragma: no cover - caught by QA first; fail closed anyway
            raise BuilderError(
                "generated waf-rules.txt does not match waf-rules.json: "
                + "; ".join(problems)
            )
        parts.append(_Part(key="waf-rules", payload=json_bytes, items=len(pack.rules)))
        parts.append(
            _Part(key="waf-rules-c", payload=txt.encode("utf-8"), items=len(pack.rules))
        )

        # 5. Supervised model.
        model_bytes, model_items = supervised_model_bytes(self._settings.ml_model_source)
        parts.append(_Part(key="ml-supervised", payload=model_bytes, items=model_items))

        qa_block = self._qa_block(yara_dir, yara_engine, pack)
        return parts, qa_block

    def _waf_pack(self) -> tuple[dict[str, object], RulePack]:
        source = self._settings.waf_rules_source
        if source is None:
            discovered = default_waf_source()
            if discovered is None:
                raise BuilderError(
                    "no WAF rule source configured and no Pillar builtin.json found; "
                    "set PILLAR_HUB_WAF_RULES_SOURCE"
                )
            source = discovered
        try:
            return load_waf_source(Path(source))
        except (ConversionError, RulePackError) as exc:
            raise BuilderError(f"WAF rule source {source} is not representable: {exc}") from exc

    def _qa_block(
        self, yara_dir: Path, yara_engine: YaraEngine, pack: RulePack
    ) -> dict[str, object]:
        """Measure what the manifest's ``qa`` block records (CONTRACT §1.3).

        ``benign_corpus_files`` is the number of corpus files scanned and
        ``benign_malicious_verdicts`` how many of them the candidate rules call
        MALICIOUS. A missing corpus is recorded as zero files: the *builder*
        must not fail on a deployment that has no Pillar checkout, but the QA
        gate refuses a snapshot with an unmeasured corpus (fail closed at the
        gate, which is where the decision belongs).
        """
        corpus_dir = self._settings.qa_benign_corpus_dir
        if corpus_dir is None:
            corpus_dir = resolve_benign_corpus(self._settings)
        if corpus_dir is not None:
            scan = measure_benign_corpus(
                Path(corpus_dir), yara_rules_dir=yara_dir, waf_pack=pack
            )
        else:
            log.warning("no benign corpus configured; QA will refuse this snapshot")
            scan = BenignScan(files=0, malicious_verdicts=0, waf_hits=0, details=[])
        return {
            "benign_corpus_files": scan.files,
            "benign_malicious_verdicts": scan.malicious_verdicts,
            "builder_version": HUB_VERSION,
            "rule_count": yara_engine.rule_count,
            "skipped_count": yara_engine.skipped_count,
        }


def _remove_tree(path: Path) -> None:
    """Best-effort recursive delete of a staging directory."""
    if not path.exists():
        return
    for entry in sorted(path.iterdir(), reverse=True):
        if entry.is_dir() and not entry.is_symlink():
            _remove_tree(entry)
        else:
            try:
                entry.unlink()
            except OSError:  # pragma: no cover - Windows file locks
                log.warning("could not remove staging file %s", entry)
    try:
        path.rmdir()
    except OSError:  # pragma: no cover
        log.warning("could not remove staging directory %s", path)
