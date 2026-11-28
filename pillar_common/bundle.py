"""Shared bundle format: signed manifest schema, signing and verification.

Both the hub (builder, publisher) and the client (``pillar/intel/hub.py``) use
this module, so it lives in ``pillar_common`` and depends on neither side. The
format is frozen in ``docs/CONTRACT.md`` §1.

Design rules, from the threat model in ``PILLAR-HUB-AGENTS.md`` §6:

* the ed25519 private key is never written or logged by the hub; signing is a
  separate offline step, so verification must never need the private key;
* the signature covers the exact bytes of ``manifest.json``, and it is checked
  **before** any field is trusted -- a manifest that fails verification is
  never interpreted;
* the accepted public keys are pinned in the client, which is what makes key
  rotation possible without a flag day;
* the manifest schema is closed: unknown fields are rejected, so a future hub
  cannot smuggle semantics past an older client.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

SCHEMA_VERSION = 1

#: Every part key the schema knows. A manifest carrying anything else is
#: rejected, so a future hub cannot smuggle semantics past an older client.
PART_KEYS: frozenset[str] = frozenset(
    {
        "hashes.sha256",
        "hashes.sha1",
        "hashes.md5",
        "iocs",
        "yara-rules",
        "waf-rules",
        "waf-rules-c",
        "ml-supervised",
    }
)

#: Parts every snapshot must carry.
REQUIRED_PARTS: frozenset[str] = frozenset(
    {
        "hashes.sha256",
        "iocs",
        "yara-rules",
        "waf-rules",
        "waf-rules-c",
        "ml-supervised",
    }
)

#: Exact top-level field set; anything missing or extra is a schema error.
TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {
        "schema",
        "version",
        "created_at",
        "expires_at",
        "channel",
        "min_client_version",
        "previous",
        "parts",
        "sources",
        "qa",
    }
)

CHANNELS: frozenset[str] = frozenset({"stable", "canary"})

PART_KEYS_FIELD = frozenset({"file", "sha256", "size", "items"})

SIGNATURE_LENGTH = 64

#: Public key file name next to ``manifest.json``.
SIGNATURE_FILE = "manifest.sig"
MANIFEST_FILE = "manifest.json"

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


class BundleError(Exception):
    """Base error for bundle format, signing and verification problems."""


class ManifestError(BundleError):
    """The manifest is structurally invalid or violates the schema."""


class SignatureError(BundleError):
    """The signature is missing, truncated, made by another key, or invalid."""


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


def _iso(moment: datetime) -> str:
    """Render a datetime as the canonical ``...Z`` UTC form."""
    if moment.tzinfo is None:
        raise ManifestError("datetime must be timezone-aware")
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: object, where: str) -> datetime:
    if not isinstance(value, str) or not _ISO_RE.match(value):
        raise ManifestError(f"{where} must be an ISO-8601 UTC string ending in Z")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError as exc:
        raise ManifestError(f"{where} is not a valid timestamp: {exc}") from exc


def _version_tuple(value: str) -> tuple[int, ...]:
    """Parse ``"0.1.0"`` into ``(0, 1, 0)`` for comparison.

    Unparsable versions compare as ``(0,)`` so an operator typo can never make
    ``min_client_version`` reject every client silently.
    """
    parts: list[int] = []
    for chunk in value.split("."):
        digits = re.match(r"\d+", chunk.strip())
        if digits is None:
            break
        parts.append(int(digits.group(0)))
    return tuple(parts) or (0,)


def snapshot_dir_name(version: int, created_at: datetime) -> str:
    """``v000123-20261128T093000Z`` -- the immutable directory name."""
    if version < 1:
        raise ManifestError("version must be >= 1")
    return f"v{version:06d}-{created_at.astimezone(UTC).strftime('%Y%m%dT%H%M%SZ')}"


# --------------------------------------------------------------------------
# value objects
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class PartInfo:
    """One artifact inside a snapshot."""

    file: str
    sha256: str
    size: int
    items: int


@dataclass(frozen=True)
class Manifest:
    """The signed description of a snapshot."""

    schema: int
    version: int
    created_at: datetime
    expires_at: datetime
    channel: str
    min_client_version: str
    previous: int | None
    parts: dict[str, PartInfo]
    sources: dict[str, str]
    qa: dict[str, object] = field(default_factory=dict)

    def part(self, key: str) -> PartInfo:
        try:
            return self.parts[key]
        except KeyError:
            raise ManifestError(f"manifest has no {key!r} part") from None


@dataclass(frozen=True)
class BuildResult:
    """A snapshot written to disk but not yet signed or published.

    Shared between the builder, the QA gate, the publisher and the CLI so no
    module has to import another one just for this value.
    """

    version: int
    snapshot_dir: Path
    manifest: Manifest
    part_sizes: dict[str, int] = field(default_factory=dict)

    def manifest_bytes(self) -> bytes:
        """Read the manifest exactly as written, for signing or verification."""
        return (self.snapshot_dir / MANIFEST_FILE).read_bytes()


# --------------------------------------------------------------------------
# serialization
# --------------------------------------------------------------------------


def _part_to_dict(info: PartInfo) -> dict[str, Any]:
    return {
        "file": info.file,
        "sha256": info.sha256,
        "size": info.size,
        "items": info.items,
    }


def manifest_to_dict(m: Manifest) -> dict[str, Any]:
    """Convert to the exact JSON object the schema documents."""
    return {
        "schema": m.schema,
        "version": m.version,
        "created_at": _iso(m.created_at),
        "expires_at": _iso(m.expires_at),
        "channel": m.channel,
        "min_client_version": m.min_client_version,
        "previous": m.previous,
        "parts": {key: _part_to_dict(info) for key, info in m.parts.items()},
        "sources": dict(m.sources),
        "qa": dict(m.qa),
    }


def dumps_manifest(m: Manifest) -> bytes:
    """Serialize canonically: sorted keys, no whitespace, UTF-8.

    This is the **only** way a manifest may be serialized, so the bytes the
    builder writes and the bytes the client verifies are always identical.
    """
    return json.dumps(
        manifest_to_dict(m), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _require_str(value: object, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise ManifestError(f"{where} must be a non-empty string")
    return value


def _require_int(value: object, where: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ManifestError(f"{where} must be an integer")
    if value < minimum:
        raise ManifestError(f"{where} must be >= {minimum}")
    return value


def _plain_filename(value: object, where: str) -> str:
    """A part file must be a bare filename inside the snapshot directory."""
    name = _require_str(value, where)
    if "/" in name or "\\" in name or name in {".", ".."}:
        raise ManifestError(f"{where} must be a bare filename, got {name!r}")
    return name


def _validate_parts(raw: object) -> dict[str, PartInfo]:
    if not isinstance(raw, dict):
        raise ManifestError("parts must be an object")
    unknown = set(raw) - PART_KEYS
    if unknown:
        raise ManifestError(f"unknown part keys: {sorted(unknown)}")
    missing = REQUIRED_PARTS - set(raw)
    if missing:
        raise ManifestError(f"missing required parts: {sorted(missing)}")

    parts: dict[str, PartInfo] = {}
    for key in sorted(raw):
        entry = raw[key]
        if not isinstance(entry, dict):
            raise ManifestError(f"part {key!r} must be an object")
        unknown_fields = set(entry) - PART_KEYS_FIELD
        if unknown_fields:
            raise ManifestError(f"part {key!r} has unknown fields: {sorted(unknown_fields)}")
        missing_fields = PART_KEYS_FIELD - set(entry)
        if missing_fields:
            raise ManifestError(f"part {key!r} is missing fields: {sorted(missing_fields)}")
        digest = _require_str(entry["sha256"], f"part {key!r} sha256")
        if not _HEX64_RE.match(digest):
            raise ManifestError(f"part {key!r} sha256 must be 64 lowercase hex characters")
        parts[key] = PartInfo(
            file=_plain_filename(entry["file"], f"part {key!r} file"),
            sha256=digest,
            size=_require_int(entry["size"], f"part {key!r} size"),
            items=_require_int(entry["items"], f"part {key!r} items"),
        )
    return parts


def load_manifest(raw: bytes | str) -> Manifest:
    """Parse and validate a manifest, rejecting anything outside the schema.

    Raises:
        ManifestError: invalid JSON, missing/extra fields, or a bad value.
    """
    if isinstance(raw, str):
        payload: bytes = raw.encode("utf-8")
    else:
        payload = raw
    try:
        decoded = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"manifest is not valid JSON: {exc}") from exc
    if not isinstance(decoded, dict):
        raise ManifestError("manifest must be a JSON object")

    unknown = set(decoded) - TOP_LEVEL_KEYS
    if unknown:
        raise ManifestError(f"manifest has unknown fields: {sorted(unknown)}")
    missing = TOP_LEVEL_KEYS - set(decoded)
    if missing:
        raise ManifestError(f"manifest is missing fields: {sorted(missing)}")

    schema = _require_int(decoded["schema"], "schema", minimum=1)
    if schema != SCHEMA_VERSION:
        raise ManifestError(f"unsupported manifest schema {schema}")
    version = _require_int(decoded["version"], "version", minimum=1)

    created_at = _parse_iso(decoded["created_at"], "created_at")
    expires_at = _parse_iso(decoded["expires_at"], "expires_at")
    if expires_at <= created_at:
        raise ManifestError("expires_at must be after created_at")

    channel = _require_str(decoded["channel"], "channel")
    if channel not in CHANNELS:
        raise ManifestError(f"unknown channel {channel!r}")

    min_client_version = _require_str(
        decoded["min_client_version"], "min_client_version"
    )

    previous_raw = decoded["previous"]
    if previous_raw is None:
        previous: int | None = None
    else:
        previous = _require_int(previous_raw, "previous", minimum=1)
        if previous >= version:
            raise ManifestError("previous must be lower than version")

    parts = _validate_parts(decoded["parts"])

    sources_raw = decoded["sources"]
    if not isinstance(sources_raw, dict):
        raise ManifestError("sources must be an object")
    sources: dict[str, str] = {}
    for name, stamp in sources_raw.items():
        if not isinstance(name, str):
            raise ManifestError("source names must be strings")
        sources[name] = _require_str(stamp, f"source {name!r}")

    qa_raw = decoded["qa"]
    if not isinstance(qa_raw, dict):
        raise ManifestError("qa must be an object")

    return Manifest(
        schema=schema,
        version=version,
        created_at=created_at,
        expires_at=expires_at,
        channel=channel,
        min_client_version=min_client_version,
        previous=previous,
        parts=parts,
        sources=sources,
        qa=dict(qa_raw),
    )


def build_manifest(
    *,
    version: int,
    created_at: datetime,
    expires_at: datetime,
    channel: str,
    min_client_version: str,
    previous: int | None,
    parts: dict[str, PartInfo],
    sources: dict[str, str],
    qa: dict[str, object],
    schema: int = SCHEMA_VERSION,
) -> Manifest:
    """Assemble a manifest and validate it before anyone can sign it."""
    candidate = Manifest(
        schema=schema,
        version=version,
        created_at=created_at,
        expires_at=expires_at,
        channel=channel,
        min_client_version=min_client_version,
        previous=previous,
        parts=dict(parts),
        sources=dict(sources),
        qa=dict(qa),
    )
    # Round-trip so the in-memory value can never describe something the
    # serialized form would reject (or vice versa).
    return load_manifest(dumps_manifest(candidate))


# --------------------------------------------------------------------------
# keys and signatures
# --------------------------------------------------------------------------


def generate_keypair() -> Ed25519PrivateKey:
    """Create a new ed25519 private key (used by ``pillar-hub keygen``)."""
    return Ed25519PrivateKey.generate()


def load_private_key(path: Path) -> Ed25519PrivateKey:
    """Load an ed25519 signing key from a raw 32-byte seed or a PEM key.

    Raises:
        BundleError: unreadable file, wrong length, or not an ed25519 key.
    """
    path = Path(path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise BundleError(f"cannot read signing key {path}: {exc}") from exc

    if len(raw) == 32:
        try:
            return Ed25519PrivateKey.from_private_bytes(raw)
        except ValueError as exc:  # pragma: no cover - 32 bytes is always valid
            raise BundleError(f"invalid raw ed25519 seed in {path}: {exc}") from exc

    try:
        loaded = serialization.load_pem_private_key(raw, password=None)
    except (ValueError, TypeError) as exc:
        raise BundleError(
            f"signing key {path} is neither a 32-byte seed nor a PEM private key"
        ) from exc
    if not isinstance(loaded, Ed25519PrivateKey):
        raise BundleError(f"signing key {path} is not an ed25519 key")
    return loaded


def save_private_key(key: Ed25519PrivateKey, path: Path) -> None:
    """Write a raw 32-byte seed with owner-only permissions.

    Refuses to overwrite: replacing a signing key by accident would orphan every
    published snapshot's trust root.
    """
    path = Path(path)
    if path.exists():
        raise BundleError(f"refusing to overwrite existing key {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    seed = key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path.write_bytes(seed)
    try:
        path.chmod(0o600)
    except OSError:  # pragma: no cover - Windows ACLs; best effort
        pass


def public_key_b64(key: Ed25519PrivateKey) -> str:
    """Base64 of the raw 32-byte public key, the form clients pin."""
    raw = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def load_public_keys(values: str | list[str]) -> list[Ed25519PublicKey]:
    """Parse a comma-separated (or list) set of pinned base64 public keys."""
    if isinstance(values, str):
        chunks = [chunk.strip() for chunk in values.split(",")]
    else:
        chunks = [chunk.strip() for chunk in values]
    keys: list[Ed25519PublicKey] = []
    for chunk in chunks:
        if not chunk:
            continue
        padded = chunk + "=" * (-len(chunk) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise BundleError(f"public key is not valid base64: {exc}") from exc
        if len(raw) != 32:
            raise BundleError(
                f"public key must decode to 32 raw bytes, got {len(raw)}"
            )
        try:
            keys.append(Ed25519PublicKey.from_public_bytes(raw))
        except ValueError as exc:  # pragma: no cover - 32 bytes is always valid
            raise BundleError(f"invalid ed25519 public key: {exc}") from exc
    if not keys:
        raise BundleError("no public keys configured")
    return keys


def sign_manifest(m: Manifest, key: Ed25519PrivateKey) -> bytes:
    """Sign the canonical manifest bytes; returns the raw 64-byte signature."""
    return key.sign(dumps_manifest(m))


def verify_signature(raw: bytes, signature: bytes, pubkeys: list[Ed25519PublicKey]) -> None:
    """Require a valid signature from *any* pinned key.

    Raises:
        SignatureError: truncated signature, or no pinned key validates it.
    """
    if not pubkeys:
        raise SignatureError("no pinned public keys; refusing to trust any bundle")
    if not isinstance(signature, (bytes, bytearray)):
        raise SignatureError("signature must be bytes")
    if len(signature) != SIGNATURE_LENGTH:
        raise SignatureError(
            f"signature must be {SIGNATURE_LENGTH} bytes, got {len(signature)}"
        )
    for key in pubkeys:
        try:
            key.verify(bytes(signature), raw)
        except InvalidSignature:
            continue
        return
    raise SignatureError("manifest signature does not match any pinned public key")


def verify_manifest(
    raw: bytes, signature: bytes, pubkeys: list[Ed25519PublicKey]
) -> Manifest:
    """Verify the signature first, then validate the manifest.

    The order matters: fields are not interpreted until the signature proves the
    bytes came from a key we pinned.

    Raises:
        SignatureError: bad, truncated or foreign signature.
        ManifestError: signature is good but the manifest violates the schema.
    """
    verify_signature(raw, signature, pubkeys)
    return load_manifest(raw)


# --------------------------------------------------------------------------
# on-disk verification
# --------------------------------------------------------------------------


def sha256_file(path: Path) -> str:
    """Hex SHA-256 of a file, streamed."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_snapshot_dir(path: Path, pubkeys: list[Ed25519PublicKey]) -> Manifest:
    """Verify ``manifest.sig`` and every part's size and hash on disk.

    Raises:
        BundleError: missing files, wrong size, wrong hash, or bad signature.
    """
    path = Path(path)
    manifest_path = path / MANIFEST_FILE
    signature_path = path / SIGNATURE_FILE
    if not manifest_path.is_file():
        raise BundleError(f"{path} has no {MANIFEST_FILE}")
    if not signature_path.is_file():
        raise BundleError(f"{path} has no {SIGNATURE_FILE}")

    raw = manifest_path.read_bytes()
    manifest = verify_manifest(raw, signature_path.read_bytes(), pubkeys)

    for key, info in manifest.parts.items():
        part_path = path / info.file
        if not part_path.is_file():
            raise BundleError(f"part {key!r} is missing: {info.file}")
        size = part_path.stat().st_size
        if size != info.size:
            raise BundleError(
                f"part {key!r} size is {size}, manifest says {info.size}"
            )
        digest = sha256_file(part_path)
        if digest != info.sha256:
            raise BundleError(
                f"part {key!r} sha256 is {digest}, manifest says {info.sha256}"
            )
    return manifest


def sign_snapshot_dir(path: Path, key: Ed25519PrivateKey) -> Path:
    """Sign ``manifest.json`` in place, writing ``manifest.sig`` beside it."""
    path = Path(path)
    manifest_path = path / MANIFEST_FILE
    if not manifest_path.is_file():
        raise BundleError(f"{path} has no {MANIFEST_FILE}")
    signature = key.sign(manifest_path.read_bytes())
    target = path / SIGNATURE_FILE
    target.write_bytes(signature)
    return target


# --------------------------------------------------------------------------
# acceptance policy (shared with the client)
# --------------------------------------------------------------------------


def check_acceptance(
    m: Manifest,
    *,
    installed_version: int,
    now: datetime,
    client_version: str,
) -> list[str]:
    """Return the reasons to reject this manifest; empty means accept.

    This encodes the anti-rollback and anti-freeze controls from the threat
    model, so the client and the hub's own tests agree on the policy:

    * rollback: a version at or below the installed one is never accepted;
    * freeze: an expired manifest is refused so a blocked update cannot pin a
      client to stale data forever;
    * schema: an unknown schema is refused rather than half-understood;
    * compatibility: a snapshot demanding a newer client is refused.
    """
    reasons: list[str] = []
    if m.schema != SCHEMA_VERSION:
        reasons.append(f"unsupported manifest schema {m.schema}")
    if m.version <= installed_version:
        reasons.append(
            f"rollback: version {m.version} is not newer than installed {installed_version}"
        )
    if now.tzinfo is None:
        raise ManifestError("now must be timezone-aware")
    if m.expires_at <= now.astimezone(UTC):
        reasons.append(f"expired: manifest expired at {_iso(m.expires_at)}")
    if _version_tuple(m.min_client_version) > _version_tuple(client_version):
        reasons.append(
            f"client too old: manifest requires {m.min_client_version}, have {client_version}"
        )
    return reasons


def default_expiry(created_at: datetime, ttl_hours: int = 168) -> datetime:
    """``expires_at`` for a new snapshot: created_at plus the configured TTL."""
    if ttl_hours < 1:
        raise ManifestError("snapshot TTL must be at least one hour")
    return created_at + timedelta(hours=ttl_hours)
