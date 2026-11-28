"""Publish a signed snapshot into the static web root.

This is the last step before a bundle becomes reachable by every client, so it is
also the last line of defence: a snapshot is copied **only** when ``manifest.sig``
exists and verifies against the pinned public keys, and every part's size and
SHA-256 matches the manifest. A hub whose signing key was stolen still cannot
serve a forged bundle through this module, because the hub does not hold a
private key at all -- it holds the *public* key and refuses anything that key did
not sign (spec §6, ``docs/CONTRACT.md`` §7).

Atomicity is the other half. Two rules, both enforced here:

1. a snapshot is staged in a directory on the **same filesystem** and moved into
   place with :func:`os.replace`, so a reader never sees a partially written
   directory under ``snapshots/``;
2. ``channels/<channel>.json`` is written **last**, with the same
   write-then-replace dance, so a client that polls the pointer either sees the
   old version or the new one, never a pointer to a half-copied snapshot.

The web root is served by nginx as static files. Nothing in this module needs an
app server, a database or a network connection.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import tempfile
from pathlib import Path
from typing import Final

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from pillar_common.bundle import (
    MANIFEST_FILE,
    SIGNATURE_FILE,
    BuildResult,
    BundleError,
    Manifest,
    ManifestError,
    load_manifest,
    load_public_keys,
    sha256_file,
    verify_snapshot_dir,
)
from pillar_hub.settings import HubSettings

log = logging.getLogger(__name__)

#: Directory names inside the web root, fixed by ``docs/CONTRACT.md`` §7.
SNAPSHOTS_DIR = "snapshots"
CHANNELS_DIR = "channels"

#: Prefix of the staging directories. They live under the web root so the final
#: move is a same-filesystem rename; nginx never serves them because the site
#: config only exposes ``snapshots/`` and ``channels/``.
STAGING_PREFIX = ".staging-"

#: A channel pointer is tiny JSON; anything larger is a corrupted file.
MAX_POINTER_BYTES = 64 * 1024


class PublishError(BundleError):
    """A snapshot cannot be published; the channel pointer was left untouched."""


class Publisher:
    """Copy verified snapshots into ``settings.web_root`` and move the pointer."""

    def __init__(self, settings: HubSettings) -> None:
        self.settings = settings
        self.web_root = Path(settings.web_root)

    # ------------------------------------------------------------------
    # paths
    # ------------------------------------------------------------------

    @property
    def snapshots_root(self) -> Path:
        """``<web_root>/snapshots`` -- the immutable snapshot directories."""
        return self.web_root / SNAPSHOTS_DIR

    @property
    def channels_root(self) -> Path:
        """``<web_root>/channels`` -- one JSON pointer per channel."""
        return self.web_root / CHANNELS_DIR

    def channel_pointer_path(self, channel: str) -> Path:
        """``<web_root>/channels/<channel>.json``."""
        _validate_channel(channel)
        return self.channels_root / f"{channel}.json"

    def public_snapshot_dir(self, version: int) -> Path | None:
        """Return the published directory for ``version``, if any.

        The timestamp suffix is cosmetic (``docs/CONTRACT.md`` §1.1), so the
        version prefix is the only part matched.
        """
        prefix = f"v{version:06d}-"
        root = self.snapshots_root
        if not root.is_dir():
            return None
        for candidate in sorted(root.iterdir()):
            if candidate.is_dir() and candidate.name.startswith(prefix):
                return candidate
        return None

    # ------------------------------------------------------------------
    # publish
    # ------------------------------------------------------------------

    def publish(self, result: BuildResult, *, channel: str | None = None) -> Path:
        """Verify, copy and *then* point ``channel`` at ``result.version``.

        Args:
            result: The signed snapshot to publish.
            channel: Channel to update; defaults to ``settings.channel``.

        Returns:
            The public snapshot directory (``<web_root>/snapshots/v000123-...``).

        Raises:
            PublishError: the snapshot is unsigned, signed by an unknown key, or
                a part does not match the manifest. Nothing is copied and the
                channel pointer is not touched.
        """
        target_channel = channel or self.settings.channel
        _validate_channel(target_channel)

        source = Path(result.snapshot_dir)
        manifest, keys = self._verify_source(source, result)

        self.snapshots_root.mkdir(parents=True, exist_ok=True)
        self.channels_root.mkdir(parents=True, exist_ok=True)

        destination = self._install_snapshot(source, manifest, keys)
        # Pointer last: until this line, clients keep reading the old version.
        self._write_pointer(target_channel, destination, manifest)
        log.info(
            "published v%d to %s (channel %s)", manifest.version, destination.name, target_channel
        )
        return destination

    def _verify_source(
        self, source: Path, result: BuildResult
    ) -> tuple[Manifest, list[Ed25519PublicKey]]:
        """Refuse anything that is not a correctly signed, complete snapshot."""
        if not source.is_dir():
            raise PublishError(f"snapshot directory does not exist: {source}")
        if not (source / MANIFEST_FILE).is_file():
            raise PublishError(f"{source} has no {MANIFEST_FILE}")
        if not (source / SIGNATURE_FILE).is_file():
            raise PublishError(
                f"{source} has no {SIGNATURE_FILE}; run `pillar-hub sign` on the "
                "offline machine before publishing"
            )
        if not self.settings.public_keys.strip():
            raise PublishError(
                "no pinned public keys configured (PILLAR_HUB_PUBLIC_KEYS); "
                "refusing to publish a snapshot nobody can verify"
            )

        try:
            keys = load_public_keys(self.settings.public_keys)
        except BundleError as exc:
            raise PublishError(f"cannot load pinned public keys: {exc}") from exc

        try:
            manifest = verify_snapshot_dir(source, keys)
        except BundleError as exc:
            raise PublishError(f"refusing to publish {source.name}: {exc}") from exc

        # The directory on disk and the in-memory result must describe the same
        # version, or the channel pointer would advertise the wrong number.
        if manifest.version != result.version:
            raise PublishError(
                f"{source.name} contains version {manifest.version}, "
                f"but it was published as v{result.version}"
            )
        return manifest, keys

    def _install_snapshot(
        self, source: Path, manifest: Manifest, keys: list[Ed25519PublicKey]
    ) -> Path:
        """Copy ``source`` into the web root through a same-filesystem rename."""
        destination = self.snapshots_root / source.name
        existing = self.public_snapshot_dir(manifest.version)
        if existing is not None:
            # Re-publishing the same version is allowed (canary -> stable, or a
            # retry after a failed pointer write), but only when the bytes agree:
            # a snapshot directory is immutable, so rewriting v5 with different
            # content would silently change what clients may already have accepted.
            if _tree_digest(existing) != _tree_digest(source):
                raise PublishError(
                    f"v{manifest.version} is already published as {existing.name} "
                    "with different content; refusing to overwrite an immutable snapshot"
                )
            log.debug("v%d already published as %s", manifest.version, existing.name)
            return existing

        if destination.exists():
            raise PublishError(
                f"{destination} already exists; snapshot directories are immutable"
            )

        staging = self._make_staging_dir()
        try:
            staged_snapshot = staging / source.name
            _copy_tree(source, staged_snapshot)
            # Stamp the staged copy, then re-check it end to end: the copy itself
            # is the last chance for a truncated or corrupted part to slip in.
            verify_snapshot_dir(staged_snapshot, keys)
            os.replace(staged_snapshot, destination)
        except BaseException:
            _remove_tree(staging)
            raise
        _remove_tree(staging)
        return destination

    def _make_staging_dir(self) -> Path:
        """Create a staging directory on the web root's filesystem.

        ``os.replace`` of a directory is only atomic within one filesystem, so the
        staging directory has to live under the web root -- a ``/tmp`` stage would
        silently degrade to a copy between filesystems.
        """
        return Path(tempfile.mkdtemp(prefix=STAGING_PREFIX, dir=self.web_root))

    def _write_pointer(self, channel: str, destination: Path, manifest: Manifest) -> None:
        """Write ``channels/<channel>.json`` atomically, and only now."""
        pointer = {
            "latest": manifest.version,
            "manifest": f"{SNAPSHOTS_DIR}/{destination.name}/{MANIFEST_FILE}",
        }
        self._write_json_atomic(self.channel_pointer_path(channel), pointer)

    # ------------------------------------------------------------------
    # rollback / prune
    # ------------------------------------------------------------------

    def rollback(self, channel: str, to_version: int) -> None:
        """Point ``channel`` back at an already-published version.

        One command, no rebuild and no re-sign: the snapshot directory is still
        on disk and its signature still covers the manifest, so the client accepts
        it exactly as it did before. Only the pointer changes.

        Raises:
            PublishError: the channel is unknown, or that version was never
                published (or has already been pruned).
        """
        _validate_channel(channel)
        if to_version < 1:
            raise PublishError(f"version must be >= 1, got {to_version}")

        destination = self.public_snapshot_dir(to_version)
        if destination is None:
            raise PublishError(
                f"v{to_version} is not published under {self.snapshots_root}; "
                "cannot point the channel at it"
            )
        manifest_path = destination / MANIFEST_FILE
        if not manifest_path.is_file():
            raise PublishError(f"{destination} has no {MANIFEST_FILE}")
        try:
            manifest = load_manifest(manifest_path.read_bytes())
        except ManifestError as exc:
            raise PublishError(f"{destination} holds an invalid manifest: {exc}") from exc

        self.channels_root.mkdir(parents=True, exist_ok=True)
        self._write_pointer(channel, destination, manifest)
        log.info("rolled %s back to v%d", channel, manifest.version)

    def prune(self, keep: int = 5) -> list[int]:
        """Remove old snapshot directories that no channel can reach.

        The retention rule, stated exactly, so ``keep`` cannot be misread:

        * a version survives when it is one of the **``keep`` most recent**
          versions present (a floor: ``keep=5`` means the newest five are kept);
        * a version **always** survives when any ``channels/*.json`` points at it,
          when it is the ``previous`` of any channel's published version, or when
          it is the highest version present at all.

        Protection only ever *adds* versions, so ``prune`` may leave more than
        ``keep`` directories -- never fewer. ``keep`` is therefore a floor, not a
        target: a rollback stays possible even with ``keep=1``, because the
        version a channel points at and that version's predecessor are immune.

        Returns:
            The version numbers actually removed, in ascending order.
        """
        if keep < 1:
            raise PublishError(f"keep must be >= 1, got {keep}")

        published = self._published_versions()
        if not published:
            return []

        protected = self._protected_versions(published)
        newest = max(published)
        keep_set = set(sorted(published)[-keep:])

        removable = [
            version
            for version in sorted(published)
            if version not in protected and version not in keep_set and version != newest
        ]
        if not removable:
            return []

        removed: list[int] = []
        for version in removable:
            directory = self.public_snapshot_dir(version)
            if directory is None:  # pragma: no cover - version list came from here
                continue
            try:
                shutil.rmtree(directory)
            except OSError as exc:
                log.warning("could not remove %s: %s", directory.name, exc)
                continue
            removed.append(version)
            log.info("pruned %s", directory.name)
        return removed

    def _published_versions(self) -> list[int]:
        """Version numbers of the snapshot directories currently in the web root."""
        root = self.snapshots_root
        if not root.is_dir():
            return []
        versions: list[int] = []
        for candidate in root.iterdir():
            if not candidate.is_dir() or candidate.name.startswith("."):
                continue
            version = _parse_version_dir(candidate.name)
            if version is not None:
                versions.append(version)
        return sorted(versions)

    def _protected_versions(self, published: list[int]) -> set[int]:
        """Versions a channel points at, plus each channel's ``previous``."""
        protected: set[int] = set()
        pointers = self._read_pointers()
        newest = max(published)
        for channel, version in pointers.items():
            if version is None:
                log.warning("ignoring unreadable channel pointer %s", channel)
                continue
            protected.add(version)
            previous = self._manifest_previous(version)
            if previous is not None:
                protected.add(previous)
        protected.add(newest)
        return protected

    def _read_pointers(self) -> dict[str, int | None]:
        """Read every ``channels/*.json``; ``None`` marks an unreadable one."""
        pointers: dict[str, int | None] = {}
        root = self.channels_root
        if not root.is_dir():
            return pointers
        for path in sorted(root.glob("*.json")):
            try:
                if path.stat().st_size > MAX_POINTER_BYTES:
                    raise ValueError("pointer file is implausibly large")
                payload = json.loads(path.read_text(encoding="utf-8"))
                latest = payload["latest"]
                if isinstance(latest, bool) or not isinstance(latest, int):
                    raise ValueError("'latest' is not an integer")
                pointers[path.stem] = latest
            except (OSError, ValueError, KeyError, TypeError) as exc:
                log.warning("cannot read channel pointer %s: %s", path, exc)
                pointers[path.stem] = None
        return pointers

    def _manifest_previous(self, version: int) -> int | None:
        """The ``previous`` field of a published version, if it can be read."""
        directory = self.public_snapshot_dir(version)
        if directory is None:
            return None
        try:
            manifest = load_manifest((directory / MANIFEST_FILE).read_bytes())
        except (OSError, ManifestError) as exc:
            log.warning("cannot read manifest of v%d: %s", version, exc)
            return None
        return manifest.previous

    # ------------------------------------------------------------------
    # helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _write_json_atomic(path: Path, payload: dict[str, object]) -> None:
        """Write JSON so a reader sees the old file or the new one, never half.

        ``mkstemp`` creates the temp file mode ``0600`` and ``os.replace`` keeps
        that mode, so the mode must be corrected *before* the rename -- otherwise
        the channel pointer lands unreadable by nginx and every client gets 404
        on the one file that tells it what to download. Found on the first real
        deployment, where the snapshot parts were fixed but the pointer was not.
        """
        path.parent.mkdir(parents=True, exist_ok=True)
        data = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode(
            "utf-8"
        )
        handle, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
        temp_path = Path(temp_name)
        try:
            with os.fdopen(handle, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            temp_path.chmod(PUBLISHED_FILE_MODE)
            os.replace(temp_path, path)
        except BaseException:
            temp_path.unlink(missing_ok=True)
            raise


# ----------------------------------------------------------------------
# module helpers
# ----------------------------------------------------------------------


def _validate_channel(channel: str) -> None:
    """Reject anything that is not a plain channel name.

    The channel becomes a file name, so a value like ``../../etc/x`` must never
    reach :func:`open`. The closed set is ``docs/CONTRACT.md`` §1.3.
    """
    if channel not in {"stable", "canary"}:
        raise PublishError(f"unknown channel {channel!r}; expected 'stable' or 'canary'")


def _parse_version_dir(name: str) -> int | None:
    """Parse ``v000123-20261128T093000Z`` into ``123``; ``None`` if not a snapshot."""
    if not name.startswith("v") or "-" not in name:
        return None
    digits = name[1:].split("-", 1)[0]
    if not digits.isdigit():
        return None
    version = int(digits)
    return version if version >= 1 else None


#: Mode for published static files.
#:
#: ``shutil.copyfile`` copies content but NOT the mode, so a published part
#: inherits whatever the build directory had -- and the builder writes under a
#: service-user state dir, which can be ``0600``. nginx runs as an unprivileged
#: user and then answers 404 for every part. Found on the first real server: the
#: hub published successfully and served nothing.
PUBLISHED_FILE_MODE: Final = 0o644
PUBLISHED_DIR_MODE: Final = 0o755


def _copy_tree(source: Path, destination: Path) -> None:
    """Copy a snapshot directory, preserving no metadata and never following links.

    The builder writes plain files; symlinks are refused rather than copied, so a
    tampered build directory cannot smuggle a link into the web root.

    Modes are set explicitly rather than copied: the web root is world-readable
    static content served by an unprivileged nginx worker, and inheriting the
    build directory's restrictive mode makes every part a 404.
    """
    destination.mkdir(parents=True)
    destination.chmod(PUBLISHED_DIR_MODE)
    for entry in sorted(source.iterdir()):
        if entry.is_symlink():
            raise PublishError(f"refusing to publish symlink {entry.name}")
        if not entry.is_file():
            raise PublishError(
                f"refusing to publish {entry.name}: snapshot dirs must contain only files"
            )
        target = destination / entry.name
        shutil.copyfile(entry, target)
        target.chmod(PUBLISHED_FILE_MODE)


def _tree_digest(root: Path) -> dict[str, str]:
    """Content identity of a snapshot directory: ``{filename: sha256}``.

    Content, not size: two builds of the same version could plausibly have equal
    sizes and different bytes, and treating that as "identical" would defeat the
    immutability check.
    """
    return {
        entry.name: sha256_file(entry) for entry in root.iterdir() if entry.is_file()
    }


def _remove_tree(path: Path) -> None:
    """Best-effort removal of a staging directory."""
    try:
        shutil.rmtree(path)
    except OSError as exc:  # pragma: no cover - only a filesystem problem
        log.warning("could not clean up staging dir %s: %s", path, exc)
