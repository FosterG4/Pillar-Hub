"""Load and validate ``sources.toml``: the pinned list of rule sources.

The file is the *only* place a source is declared. Every field is validated here
so a typo fails at load time with the source named, rather than halfway through
a network fetch:

* ``id`` matches ``[a-z0-9-]+`` and is unique — it is the tarball's top-level
  directory and the client's namespace prefix (HC-5), so a collision would
  silently merge two sources.
* ``ref`` is a **full 40-hex commit sha**. A branch or tag is rejected: a moving
  ref is exactly the supply-chain hole pinning exists to close.
* ``repo`` is ``owner/name``; ``include``/``exclude`` are non-empty glob lists
  for git sources (``exclude`` may be empty); ``license`` and ``attribution``
  are non-empty strings.

Release-asset sources (``kind = "release_asset"``) are pinned by ``tag`` +
``asset`` + ``asset_sha256`` instead of a commit, because a GitHub release is not
a git ref we can resolve to a commit without a second API call.

Nothing here touches the network.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

#: Source kinds this module understands.
KIND_GIT: Final = "git"
KIND_RELEASE_ASSET: Final = "release_asset"
SOURCE_KINDS: Final = frozenset({KIND_GIT, KIND_RELEASE_ASSET})

#: Tiers the index may carry (HC-3). ``core`` is granted only by the QA gate.
TIERS: Final = frozenset({"core", "extended"})

#: ``id`` becomes a tar directory name and a client namespace component.
_ID_RE: Final = re.compile(r"^[a-z0-9-]+$")

#: A full git commit sha. Deliberately anchored: an abbreviated sha is ambiguous.
_SHA_RE: Final = re.compile(r"^[0-9a-f]{40}$")

#: A SHA-256 digest, 64 hex characters. Used for release-asset content pins.
_SHA256_RE: Final = re.compile(r"^[0-9a-f]{64}$")

#: ``owner/name`` on GitHub. No scheme, no trailing slash, no ``..``.
_REPO_RE: Final = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")

#: Ref values that are obviously a branch; rejected with a pointed message.
_BRANCH_NAMES: Final = frozenset({"main", "master", "head", "trunk", "latest", "develop"})

#: Directory of this module, so the default sources file resolves next to it.
SOURCE_FILE: Final = Path(__file__).resolve().parent / "sources.toml"

#: The one file every release-asset source is expected to declare in this repo's
#: sources.toml. Kept as a constant so error messages can name it.
DEFAULT_SOURCES_FILE: Final = SOURCE_FILE


class SourcesError(ValueError):
    """``sources.toml`` is missing or invalid.

    Raised instead of a bare ``KeyError``/``ValueError`` so callers can tell a
    bad configuration apart from a fetch failure, and so the message can name the
    offending source.
    """


@dataclass(frozen=True)
class Source:
    """One pinned rule source.

    ``kind`` decides which of the remaining fields are meaningful:

    * ``git`` — ``ref`` (commit sha) plus ``include``/``exclude`` globs;
    * ``release_asset`` — ``tag``/``asset``/``asset_sha256`` plus a ``filter``
      regex applied per rule.

    ``default_tier`` is a *default*: the QA gate may only ever downgrade, never
    upgrade, and only a source with zero benign-corpus hits may be ``core``.
    """

    id: str
    repo: str
    license: str
    attribution: str
    default_tier: str
    kind: str = KIND_GIT
    ref: str | None = None
    include: tuple[str, ...] = field(default_factory=tuple)
    exclude: tuple[str, ...] = field(default_factory=tuple)
    tag: str | None = None
    asset: str | None = None
    asset_sha256: str | None = None
    filter: str | None = None
    #: Free-form note carried into ``NOTICE.txt`` verbatim (e.g. the DRL-1.1 /
    #: NOASSERTION discrepancy, or "repo is archived").
    note: str = ""

    def __post_init__(self) -> None:
        if self.kind not in SOURCE_KINDS:
            raise SourcesError(
                f"source {self.id!r}: unknown kind {self.kind!r}; "
                f"expected one of {sorted(SOURCE_KINDS)}"
            )
        if not _ID_RE.match(self.id):
            raise SourcesError(
                f"source {self.id!r}: id must match [a-z0-9-]+ "
                "(it becomes a tar directory and a client namespace prefix)"
            )
        if not _REPO_RE.match(self.repo):
            raise SourcesError(f"source {self.id!r}: repo must be 'owner/name', got {self.repo!r}")
        if self.default_tier not in TIERS:
            raise SourcesError(
                f"source {self.id!r}: default_tier must be one of {sorted(TIERS)}, "
                f"got {self.default_tier!r}"
            )
        if not self.license.strip():
            raise SourcesError(f"source {self.id!r}: license must not be empty")
        if not self.attribution.strip():
            raise SourcesError(f"source {self.id!r}: attribution must not be empty")
        if self.kind == KIND_GIT:
            self._validate_git()
        else:
            self._validate_release_asset()

    def _validate_git(self) -> None:
        ref = self.ref
        if not ref:
            raise SourcesError(f"source {self.id!r}: git sources require a 'ref'")
        if ref.lower() in _BRANCH_NAMES:
            raise SourcesError(
                f"source {self.id!r}: ref {ref!r} is a branch name; "
                "pin a full 40-hex commit sha instead (spec: no moving refs)"
            )
        if not _SHA_RE.match(ref):
            raise SourcesError(
                f"source {self.id!r}: ref {ref!r} is not a full 40-hex commit sha; "
                "an abbreviated sha or a tag is ambiguous for a supply-chain pin"
            )
        if not self.include:
            raise SourcesError(f"source {self.id!r}: git sources require a non-empty 'include'")

    def _validate_release_asset(self) -> None:
        for name in ("tag", "asset", "asset_sha256"):
            if not getattr(self, name):
                raise SourcesError(
                    f"source {self.id!r}: release_asset sources require {name!r}"
                )
        if not _SHA256_RE.match(str(self.asset_sha256)):
            raise SourcesError(
                f"source {self.id!r}: asset_sha256 must be a full 64-hex sha256"
            )

    def pin_description(self) -> str:
        """A short human-readable description of the pin, for logs and NOTICE."""
        if self.kind == KIND_GIT:
            return f"commit {self.ref}"
        return f"release {self.tag} asset {self.asset} (sha256 {self.asset_sha256})"


def _require_str(entry: dict[str, Any], key: str, source_label: str) -> str:
    """Read a required non-empty string field, naming the source on failure."""
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip():
        raise SourcesError(f"source {source_label}: missing or empty {key!r}")
    return value.strip()


def _str_or_empty(value: object) -> str:
    """Read an optional string field, treating non-strings as absent."""
    return value if isinstance(value, str) else ""


def _string_list(entry: dict[str, Any], key: str, source_label: str) -> tuple[str, ...]:
    """Read an optional list-of-strings field; ``None`` becomes an empty tuple."""
    value = entry.get(key)
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise SourcesError(f"source {source_label}: {key!r} must be a list of strings")
    return tuple(value)


def parse_sources(data: dict[str, Any], *, origin: str = "<memory>") -> list[Source]:
    """Validate a decoded ``sources.toml`` document and return the sources.

    Args:
        data: The decoded TOML document.
        origin: Where it came from, used in error messages.

    Raises:
        SourcesError: the document is malformed, has no ``[[source]]``, has a
            duplicate id, or a source fails :class:`Source` validation.
    """
    raw_sources = data.get("source")
    if not isinstance(raw_sources, list) or not raw_sources:
        raise SourcesError(f"{origin}: expected a non-empty [[source]] array")

    sources: list[Source] = []
    seen: set[str] = set()
    for index, entry in enumerate(raw_sources):
        if not isinstance(entry, dict):
            raise SourcesError(f"{origin}: [[source]] #{index} must be a table")
        source_id = entry.get("id")
        label = str(source_id) if isinstance(source_id, str) and source_id else f"#{index}"
        if not isinstance(source_id, str) or not source_id.strip():
            raise SourcesError(f"{origin}: [[source]] #{index} is missing 'id'")
        if source_id in seen:
            raise SourcesError(
                f"{origin}: duplicate source id {source_id!r}; ids must be unique "
                "because they become tar directories and namespace prefixes"
            )
        seen.add(source_id)
        sources.append(
            Source(
                id=source_id.strip(),
                repo=_require_str(entry, "repo", label),
                license=_require_str(entry, "license", label),
                attribution=_require_str(entry, "attribution", label),
                default_tier=_require_str(entry, "default_tier", label),
                kind=(entry.get("kind") or KIND_GIT) if isinstance(entry.get("kind") or KIND_GIT, str) else KIND_GIT,
                ref=entry.get("ref") if isinstance(entry.get("ref"), str) else None,
                include=_string_list(entry, "include", label),
                exclude=_string_list(entry, "exclude", label),
                tag=entry.get("tag") if isinstance(entry.get("tag"), str) else None,
                asset=entry.get("asset") if isinstance(entry.get("asset"), str) else None,
                asset_sha256=(
                    entry.get("asset_sha256") if isinstance(entry.get("asset_sha256"), str) else None
                ),
                filter=entry.get("filter") if isinstance(entry.get("filter"), str) else None,
                note=_str_or_empty(entry.get("note")),
            )
        )
    return sources


def load_sources(path: Path | None = None) -> list[Source]:
    """Read and validate ``sources.toml``.

    Args:
        path: The file to read. Defaults to the copy shipped next to this module.

    Raises:
        SourcesError: the file is missing, is not valid TOML, or fails validation.
    """
    target = Path(path) if path is not None else SOURCE_FILE
    try:
        raw = target.read_bytes()
    except OSError as exc:
        raise SourcesError(f"cannot read sources file {target}: {exc}") from exc
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise SourcesError(f"sources file {target} is not valid TOML: {exc}") from exc
    return parse_sources(data, origin=str(target))


__all__ = [
    "DEFAULT_SOURCES_FILE",
    "KIND_GIT",
    "KIND_RELEASE_ASSET",
    "SOURCE_FILE",
    "SOURCE_KINDS",
    "TIERS",
    "Source",
    "SourcesError",
    "load_sources",
    "parse_sources",
]
