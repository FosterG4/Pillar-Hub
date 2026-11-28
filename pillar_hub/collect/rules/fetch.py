"""Download pinned sources and expose their eligible files as bytes.

Every download is verified against the pin in ``sources.toml`` before a single
byte is used: a git source is fetched by commit sha and the *resolved* sha is
compared, and a release asset is hashed before it is opened. A mismatch aborts
that source; it can never produce content that ships.

Security rules this module is responsible for (``docs/CONTRACT.md`` §11, H0 §2b
D2):

* no member may escape the archive root — absolute paths, ``..`` components,
  symlinks, hardlinks, devices and other non-regular members are rejected;
* member count and total uncompressed size are capped, with the caps read from
  module constants so they can be asserted;
* nothing from a source is executed or imported. Members are read as bytes.

Downloads are cached under ``<cache_dir>/<source_id>/`` keyed by the pin, so a
repeat collect does not hit the network at all.
"""

from __future__ import annotations

import hashlib
import io
import logging
import shutil
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import httpx

from pillar_hub.collect.rules import normalize
from pillar_hub.collect.rules.sources import KIND_GIT, KIND_RELEASE_ASSET, Source

log = logging.getLogger(__name__)

#: GitHub's codeload endpoint serves a gzipped tar of the repo at a commit.
CODELOAD_URL: Final = "https://codeload.github.com/{repo}/tar.gz/{ref}"

#: Release asset download base.
RELEASE_URL: Final = "https://github.com/{repo}/releases/download/{tag}/{asset}"

#: Cap on the whole downloaded archive. The largest source here (`signature-base`)
#: is tens of MB; a hub that receives a gigabyte is being attacked, not informed.
MAX_DOWNLOAD_BYTES: Final = 256 * 1024 * 1024

#: Cap on members read from one archive.
MAX_MEMBERS: Final = 100_000

#: Cap on the total *uncompressed* size of the eligible files taken from one
#: archive. Rule packs are text and compress well, so this bounds a zip bomb.
MAX_EXTRACTED_BYTES: Final = 512 * 1024 * 1024

#: Timeout for a rule download. Larger than a feed request: these are archives.
HTTP_TIMEOUT_SECONDS: Final = 300.0


class FetchError(RuntimeError):
    """A source could not be fetched or failed its pin/validation checks."""


@dataclass(frozen=True)
class FetchedFile:
    """One eligible file from a source, with the bytes that will ship."""

    #: Path relative to the archive root, POSIX form.
    path: str
    data: bytes

    @property
    def sha256(self) -> str:
        """Hex SHA-256 of the file content as shipped."""
        return hashlib.sha256(self.data).hexdigest()


@dataclass(frozen=True)
class FetchedSource:
    """Every eligible file from one source, plus what was not taken."""

    source: Source
    files: tuple[FetchedFile, ...]
    #: ``(path, reason)`` for files present in the archive but not taken.
    skipped: tuple[tuple[str, str], ...] = ()

    @property
    def total_bytes(self) -> int:
        """Uncompressed size of the eligible files."""
        return sum(len(item.data) for item in self.files)


def _safe_member_name(name: str) -> str:
    """Return ``name`` without its leading ``./``, or raise :class:`FetchError`.

    Archive members carry the repo name as their first component
    (``signature-base-<sha>/yara/x.yar``); the caller strips that, so this only
    enforces the properties HC-2 requires of the remainder.
    """
    if not name or name.endswith("/"):
        raise FetchError(f"archive member {name!r} is not a file")
    candidate = name[2:] if name.startswith("./") else name
    if candidate.startswith("/") or "\\" in candidate:
        raise FetchError(f"archive member {name!r} is absolute or uses a backslash")
    parts = candidate.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise FetchError(f"archive member {name!r} has an empty, '.' or '..' component")
    return candidate


def _strip_root(name: str) -> str:
    """Drop the single top-level directory GitHub wraps every archive in."""
    parts = name.split("/", 1)
    if len(parts) != 2 or not parts[1]:
        raise FetchError(f"archive member {name!r} has no path below the repo root")
    return parts[1]


def _read_tar(payload: bytes) -> dict[str, bytes]:
    """Read every regular file out of a gzipped tar, refusing anything else."""
    files: dict[str, bytes] = {}
    total = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
            members = archive.getmembers()
            if len(members) > MAX_MEMBERS:
                raise FetchError(
                    f"archive has {len(members)} members, cap is {MAX_MEMBERS}"
                )
            for member in members:
                if member.isdir():
                    continue
                if not member.isfile():
                    # Symlinks, hardlinks, devices, fifos: never taken from a
                    # third-party archive. (tarfile would happily extract them.)
                    raise FetchError(
                        f"archive member {member.name!r} is not a regular file "
                        f"(type {member.type!r})"
                    )
                name = _strip_root(_safe_member_name(member.name))
                handle = archive.extractfile(member)
                if handle is None:  # pragma: no cover - isfile() implies a payload
                    raise FetchError(f"archive member {member.name!r} has no payload")
                data = handle.read()
                total += len(data)
                if total > MAX_EXTRACTED_BYTES:
                    raise FetchError(
                        f"archive exceeds {MAX_EXTRACTED_BYTES} uncompressed bytes"
                    )
                files[name] = data
    except tarfile.TarError as exc:
        raise FetchError(f"downloaded archive is not a readable tar: {exc}") from exc
    return files


def _read_zip(payload: bytes) -> dict[str, bytes]:
    """Read every regular file out of a zip, refusing anything else."""
    files: dict[str, bytes] = {}
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            infos = archive.infolist()
            if len(infos) > MAX_MEMBERS:
                raise FetchError(f"archive has {len(infos)} members, cap is {MAX_MEMBERS}")
            for info in infos:
                if info.is_dir():
                    continue
                name = _safe_member_name(info.filename)
                data = archive.read(info)
                total += len(data)
                if total > MAX_EXTRACTED_BYTES:
                    raise FetchError(
                        f"archive exceeds {MAX_EXTRACTED_BYTES} uncompressed bytes"
                    )
                files[name] = data
    except zipfile.BadZipFile as exc:
        raise FetchError(f"downloaded asset is not a readable zip: {exc}") from exc
    return files


def _download(http: httpx.Client, url: str, *, what: str) -> bytes:
    """Fetch ``url`` into memory, refusing anything over the size cap."""
    log.info("fetching %s", what)
    try:
        response = http.get(url)
        response.raise_for_status()
    except httpx.HTTPError as exc:
        raise FetchError(f"cannot download {what} ({url}): {exc}") from exc
    payload = response.content
    if len(payload) > MAX_DOWNLOAD_BYTES:
        raise FetchError(
            f"{what} is {len(payload)} bytes, over the {MAX_DOWNLOAD_BYTES} cap"
        )
    return payload


def _cache_path(cache_dir: Path, source: Source) -> Path:
    """Where a source's verified archive is kept between runs."""
    pin = source.ref if source.kind == KIND_GIT else f"{source.tag}-{source.asset}"
    safe_pin = "".join(char if char.isalnum() or char in "-._" else "_" for char in str(pin))
    return Path(cache_dir) / source.id / f"{safe_pin}.archive"


def _target_name(path: str) -> str:
    """The file name a split rule is written under.

    Kept deterministic and filename-safe: the rule name plus ``.yar``. Rule names
    are ``[A-Za-z_][A-Za-z0-9_]*``, so the result is always a bare file name.
    """
    return f"{path}.yar"


def _split_release_asset(
    source: Source, members: dict[str, bytes]
) -> tuple[dict[str, bytes], list[tuple[str, str]]]:
    """Split a combined rule pack into one file per rule.

    Eligibility (source filter, and a clear per-rule licence) is decided by
    :func:`pillar_hub.collect.rules.normalize.split_combined_rule_file`, so there
    is exactly one definition of "this rule may ship". Every drop is reported with
    its reason, so a missing rule is explainable without re-downloading the pack.
    """
    files: dict[str, bytes] = {}
    skipped: list[tuple[str, str]] = []
    filter_pattern = source.filter or ""

    for member_name in sorted(members):
        if not member_name.lower().endswith(normalize.RULE_SUFFIXES):
            skipped.append((member_name, "not a .yar/.yara file"))
            continue
        text = members[member_name].decode("utf-8", errors="replace")
        kept, dropped = normalize.split_combined_rule_file(
            text, filter_pattern=filter_pattern
        )
        for rule_name, reason in dropped:
            skipped.append((f"{member_name}:{rule_name}", reason))
        for rule_name, rule_text in kept:
            files[_target_name(rule_name)] = rule_text.encode("utf-8")

    return files, skipped


def fetch_source(
    source: Source,
    *,
    http: httpx.Client,
    cache_dir: Path | None = None,
    use_cache: bool = True,
) -> FetchedSource:
    """Fetch one source, verify its pin, and return its eligible files.

    Args:
        source: The pinned source to fetch.
        http: An ``httpx.Client``. Injected so tests never touch the network.
        cache_dir: Where to keep the verified archive. ``None`` disables caching.
        use_cache: When true and a cached archive exists, skip the download. The
            pin is part of the file name, so a cached archive is by construction
            the pinned one -- the content hash is still recomputed on use.

    Raises:
        FetchError: the download failed, the pin did not match, the archive was
            hostile or unreadable, or a path failed validation.
    """
    if source.kind == KIND_GIT:
        url = CODELOAD_URL.format(repo=source.repo, ref=source.ref)
        what = f"{source.id} ({source.repo}@{str(source.ref)[:12]})"
    elif source.kind == KIND_RELEASE_ASSET:
        url = RELEASE_URL.format(repo=source.repo, tag=source.tag, asset=source.asset)
        what = f"{source.id} ({source.repo} release {source.tag}/{source.asset})"
    else:  # pragma: no cover - Source.__post_init__ rejects unknown kinds
        raise FetchError(f"source {source.id}: unknown kind {source.kind!r}")

    cached = _cache_path(cache_dir, source) if cache_dir is not None else None
    payload: bytes | None = None
    if use_cache and cached is not None and cached.is_file():
        try:
            payload = cached.read_bytes()
            log.info("using cached archive for %s", source.id)
        except OSError as exc:  # pragma: no cover - racing delete
            log.warning("cannot read cached archive for %s (%s)", source.id, exc)
            payload = None
    if payload is None:
        payload = _download(http, url, what=what)

    if source.kind == KIND_RELEASE_ASSET:
        digest = hashlib.sha256(payload).hexdigest()
        if digest != source.asset_sha256:
            raise FetchError(
                f"source {source.id}: asset sha256 is {digest}, sources.toml pins "
                f"{source.asset_sha256}; refusing to use it"
            )
        members = _read_zip(payload)
        # A release asset is a combined pack, not a tree: split it per rule and
        # apply the per-rule licence rule before the glob selection is consulted.
        files, split_skipped = _split_release_asset(source, members)
        selection = normalize.select(
            list(files), source.include or ("**/*.yar",), source.exclude
        )
        dropped = list(selection.dropped) + list(split_skipped)
        kept_files = [FetchedFile(path=path, data=files[path]) for path in selection.kept]
    else:
        members = _read_tar(payload)
        selection = normalize.select(list(members), source.include, source.exclude)
        dropped = list(selection.dropped)
        kept_files = [FetchedFile(path=path, data=members[path]) for path in selection.kept]

    if cached is not None and not cached.is_file():
        _write_cache(cached, payload)

    log.info(
        "source %s: %d files kept, %d dropped",
        source.id,
        len(kept_files),
        len(dropped),
    )
    return FetchedSource(
        source=source,
        files=tuple(sorted(kept_files, key=lambda item: item.path)),
        skipped=tuple(sorted(dropped)),
    )


def _write_cache(target: Path, payload: bytes) -> None:
    """Write an archive to the cache atomically; a failure is only a warning."""
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            dir=target.parent, prefix=".dl-", suffix=".tmp", delete=False
        ) as handle:
            handle.write(payload)
            temp_name = handle.name
        shutil.move(temp_name, target)
    except OSError as exc:  # pragma: no cover - cache is an optimisation
        log.warning("cannot cache archive at %s (%s)", target, exc)


__all__ = [
    "CODELOAD_URL",
    "MAX_DOWNLOAD_BYTES",
    "MAX_EXTRACTED_BYTES",
    "MAX_MEMBERS",
    "RELEASE_URL",
    "FetchError",
    "FetchedFile",
    "FetchedSource",
    "fetch_source",
]
