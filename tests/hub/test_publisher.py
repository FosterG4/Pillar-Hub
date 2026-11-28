"""Publisher tests: atomicity, the signature gate, and safe pruning.

Everything here uses ``tmp_path``. Snapshots are real directories signed with a
key generated inside the test, so the signature gate is exercised against the same
``pillar_common.bundle`` code the client will use. No network, no credentials.

These tests do not rely on ``tests/hub/conftest.py``: the fixtures are local so the
file runs on its own (the shared conftest is written concurrently by another
agent).
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pillar_common.bundle import (
    MANIFEST_FILE,
    SIGNATURE_FILE,
    BuildResult,
    BundleError,
    PartInfo,
    build_manifest,
    generate_keypair,
    load_manifest,
    public_key_b64,
    sign_snapshot_dir,
    snapshot_dir_name,
)
from pillar_hub.publisher import (
    CHANNELS_DIR,
    SNAPSHOTS_DIR,
    Publisher,
    PublishError,
)
from pillar_hub.settings import HubSettings

# ---------------------------------------------------------------------------
# fixtures (local by design -- see the module docstring)
# ---------------------------------------------------------------------------

#: Bodies written for the two textual parts; the hash parts are arbitrary bytes.
_TEXT_PARTS = {
    "iocs": (b'{"v":"1.1.1.1","t":"ipv4","s":"otx","r":null}\n', 1),
    "yara-rules": (b"rule noop { condition: false }\n", 1),
    "waf-rules": (b'{"name":"builtin","version":"1","rules":[]}', 0),
    "waf-rules-c": (b"", 0),
    "ml-supervised": (b'{"version":1,"trees":[]}', 0),
}


@pytest.fixture
def signing_key() -> Ed25519PrivateKey:
    """A throwaway ed25519 key; generated per test, never written to the repo."""
    return generate_keypair()


@pytest.fixture
def hub_settings(tmp_path: Path, signing_key: Ed25519PrivateKey) -> HubSettings:
    """Hub settings pointing at a temporary web root and the test public key."""
    state_dir = tmp_path / "state"
    web_root = tmp_path / "web"
    state_dir.mkdir()
    return HubSettings(
        state_dir=state_dir,
        web_root=web_root,
        public_keys=public_key_b64(signing_key),
        channel="stable",
        retain_snapshots=5,
    )


def _make_snapshot(
    root: Path,
    *,
    version: int,
    key: Ed25519PrivateKey | None = None,
    channel: str = "stable",
    previous: int | None = None,
    sign: bool = True,
    salt: str = "",
) -> BuildResult:
    """Write a complete snapshot dir under ``root`` and optionally sign it.

    ``salt`` changes the part bytes while keeping the snapshot internally
    consistent (manifest hashes + valid signature), which is what a conflicting
    re-publish of the same version looks like from the publisher's point of view.
    """
    created_at = datetime(2026, 11, 28, 9, 30, tzinfo=UTC) + timedelta(hours=version)
    tag = f"v{version}{salt}"
    parts: dict[str, PartInfo] = {
        "hashes.sha256": _part(
            "hashes.sha256.bin.zst", bytes(range(32)) * version, items=version
        ),
    }
    files: dict[str, bytes] = {
        "hashes.sha256.bin.zst": bytes(range(32)) * version,
    }
    for part_key, (body, items) in _TEXT_PARTS.items():
        filename = {
            "iocs": "iocs.jsonl.zst",
            "yara-rules": "yara-rules.tar.zst",
            "waf-rules": "waf-rules.json",
            "waf-rules-c": "waf-rules.txt",
            "ml-supervised": "ml-supervised.json",
        }[part_key]
        body = body + f"# {tag}\n".encode()
        files[filename] = body
        parts[part_key] = _part(filename, body, items=items)

    manifest = build_manifest(
        version=version,
        created_at=created_at,
        expires_at=created_at + timedelta(days=7),
        channel=channel,
        min_client_version="0.1.0",
        previous=previous,
        parts=parts,
        sources={"malwarebazaar": "2026-11-28T09:20:00Z"},
        qa={"benign_corpus_files": 40, "benign_malicious_verdicts": 0},
    )

    snapshot_dir = root / SNAPSHOTS_DIR / snapshot_dir_name(version, created_at)
    snapshot_dir.mkdir(parents=True)
    (snapshot_dir / MANIFEST_FILE).write_bytes(_canonical(manifest))
    for name, body in files.items():
        (snapshot_dir / name).write_bytes(body)

    if sign:
        sign_snapshot_dir(snapshot_dir, key or generate_keypair())
    assert all(info.size == (snapshot_dir / info.file).stat().st_size for info in parts.values())

    return BuildResult(
        version=version,
        snapshot_dir=snapshot_dir,
        manifest=manifest,
        part_sizes={name: len(body) for name, body in files.items()},
    )


def _part(filename: str, body: bytes, *, items: int) -> PartInfo:
    import hashlib

    return PartInfo(
        file=filename, sha256=hashlib.sha256(body).hexdigest(), size=len(body), items=items
    )


def _canonical(manifest: object) -> bytes:
    from pillar_common.bundle import dumps_manifest

    return dumps_manifest(manifest)  # type: ignore[arg-type]


def _read_pointer(settings: HubSettings, channel: str = "stable") -> dict[str, object]:
    path = settings.web_root / CHANNELS_DIR / f"{channel}.json"
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# publish: happy path and pointer shape
# ---------------------------------------------------------------------------


def test_publish_copies_snapshot_and_writes_pointer(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    publisher = Publisher(hub_settings)
    result = _make_snapshot(tmp_path / "build", version=7, key=signing_key)

    destination = publisher.publish(result)

    assert destination.is_dir()
    assert destination.parent == hub_settings.web_root / SNAPSHOTS_DIR
    assert destination.name.startswith("v000007-")
    for name in ("manifest.json", "manifest.sig"):
        assert (destination / name).is_file()

    pointer = _read_pointer(hub_settings)
    # Contract §7: exactly these two keys, and manifest relative to the web root.
    assert set(pointer) == {"latest", "manifest"}
    assert pointer["latest"] == 7
    assert pointer["manifest"] == f"{SNAPSHOTS_DIR}/{destination.name}/{MANIFEST_FILE}"


_POSIX_ONLY = pytest.mark.skipif(
    os.name == "nt",
    reason=(
        "Windows does not report POSIX modes: chmod(0o600) still reads back 0o666, so a "
        "permission bug is invisible here. The real deployment (AlmaLinux) is where this "
        "mattered -- publish succeeded and nginx 404'd every artifact."
    ),
)


@_POSIX_ONLY
def test_publish_makes_every_artifact_readable(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    """nginx runs as an unprivileged user: a 0600 artifact is a 404.

    Regression for the first real deployment: publish succeeded, the pointer was
    written, and nginx answered 404 for everything. `shutil.copyfile` does not
    copy the mode, so published parts inherited the private build directory's
    0600; `mkstemp` then created the pointer as 0600 too.

    Skipped on Windows, which reports 0o666 for every file and therefore cannot
    observe the bug at all.
    """
    publisher = Publisher(hub_settings)
    destination = publisher.publish(
        _make_snapshot(tmp_path / "build", version=9, key=signing_key)
    )

    published = [destination, *destination.iterdir()]
    published.append(hub_settings.web_root / CHANNELS_DIR / "stable.json")

    for path in published:
        mode = path.stat().st_mode & 0o777
        assert mode & 0o444 == 0o444, f"{path.name} is mode {mode:o}; nginx could not read it"


def test_publish_leaves_no_staging_directories(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    publisher = Publisher(hub_settings)
    publisher.publish(_make_snapshot(tmp_path / "build", version=1, key=signing_key))

    leftovers = [
        entry.name
        for entry in hub_settings.web_root.iterdir()
        if entry.name.startswith(".staging-")
    ]
    assert leftovers == []


def test_publish_canary_does_not_move_stable(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    publisher = Publisher(hub_settings)
    build_root = tmp_path / "build"
    stable = _make_snapshot(build_root, version=1, key=signing_key)
    canary = _make_snapshot(build_root, version=2, key=signing_key, channel="canary")

    publisher.publish(stable, channel="stable")
    publisher.publish(canary, channel="canary")

    assert _read_pointer(hub_settings, "stable")["latest"] == 1
    assert _read_pointer(hub_settings, "canary")["latest"] == 2


def test_republish_same_version_is_idempotent(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    """Canary -> stable republishes identical bytes; that must not fail."""
    publisher = Publisher(hub_settings)
    result = _make_snapshot(tmp_path / "build", version=3, key=signing_key)

    first = publisher.publish(result, channel="canary")
    second = publisher.publish(result, channel="stable")

    assert first == second
    assert _read_pointer(hub_settings, "stable")["latest"] == 3


# ---------------------------------------------------------------------------
# publish: refusals (the supply-chain gate)
# ---------------------------------------------------------------------------


def test_publish_refuses_unsigned_snapshot(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    publisher = Publisher(hub_settings)
    result = _make_snapshot(tmp_path / "build", version=1, key=signing_key, sign=False)

    with pytest.raises(PublishError, match="manifest.sig"):
        publisher.publish(result)

    # Nothing may be published and no pointer may exist for a refused snapshot.
    assert not (hub_settings.web_root / SNAPSHOTS_DIR).exists()
    assert not (hub_settings.web_root / CHANNELS_DIR).exists()


def test_publish_refuses_wrong_key(
    hub_settings: HubSettings, tmp_path: Path
) -> None:
    """A snapshot signed by a key outside the pinned set is not publishable."""
    publisher = Publisher(hub_settings)
    stranger = generate_keypair()
    result = _make_snapshot(tmp_path / "build", version=1, key=stranger)

    with pytest.raises(PublishError, match="refusing to publish"):
        publisher.publish(result)
    assert not (hub_settings.web_root / CHANNELS_DIR).exists()


def test_publish_accepts_rotated_key(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    """One of several pinned keys is enough -- that is how rotation works."""
    new_key = generate_keypair()
    settings = hub_settings.model_copy(
        update={"public_keys": f"{public_key_b64(signing_key)},{public_key_b64(new_key)}"}
    )
    publisher = Publisher(settings)
    result = _make_snapshot(tmp_path / "build", version=1, key=new_key)

    destination = publisher.publish(result)

    assert (destination / SIGNATURE_FILE).is_file()


def test_publish_refuses_tampered_part(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    """A part that no longer matches the signed manifest must not reach the web root."""
    publisher = Publisher(hub_settings)
    result = _make_snapshot(tmp_path / "build", version=1, key=signing_key)
    (result.snapshot_dir / "waf-rules.json").write_bytes(b'{"tampered":true}')

    with pytest.raises(PublishError):
        publisher.publish(result)
    assert not (hub_settings.web_root / CHANNELS_DIR).exists()


def test_publish_refuses_without_pinned_keys(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    """No pinned key means nobody could verify the bundle; refuse rather than guess."""
    settings = hub_settings.model_copy(update={"public_keys": ""})
    publisher = Publisher(settings)
    result = _make_snapshot(tmp_path / "build", version=1, key=signing_key)

    with pytest.raises(PublishError, match="PILLAR_HUB_PUBLIC_KEYS"):
        publisher.publish(result)


def test_publish_refuses_unknown_channel(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    """The channel becomes a filename, so it is a closed set, not operator input."""
    publisher = Publisher(hub_settings)
    result = _make_snapshot(tmp_path / "build", version=1, key=signing_key)

    with pytest.raises(PublishError, match="unknown channel"):
        publisher.publish(result, channel="../../etc/passwd")


def test_publish_refuses_symlink_in_snapshot(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    publisher = Publisher(hub_settings)
    result = _make_snapshot(tmp_path / "build", version=1, key=signing_key)
    link = result.snapshot_dir / "sneaky.json"
    try:
        os.symlink(result.snapshot_dir / MANIFEST_FILE, link)
    except (OSError, NotImplementedError):  # pragma: no cover - Windows without privilege
        pytest.skip("symlinks are not available on this platform")

    with pytest.raises(PublishError, match="symlink"):
        publisher.publish(result)


def test_publish_refuses_conflicting_version(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    """Re-publishing a version with different bytes would rewrite immutable data."""
    publisher = Publisher(hub_settings)
    publisher.publish(_make_snapshot(tmp_path / "a", version=5, key=signing_key))

    # Same version number, different part bytes, still correctly signed -- the
    # dangerous case: the bundle is valid, it just is not the one already served.
    other = _make_snapshot(tmp_path / "b", version=5, key=signing_key, salt="-other")
    conflicting = (other.snapshot_dir / "waf-rules.json").read_bytes()

    with pytest.raises(PublishError, match="different content"):
        publisher.publish(other)

    # The published copy is untouched: clients that accepted v5 keep seeing v5.
    published = publisher.public_snapshot_dir(5)
    assert published is not None
    assert (published / "waf-rules.json").read_bytes() != conflicting


def test_republish_identical_bytes_is_idempotent(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    """Byte-identical re-publish is a no-op, not an error: retries must be safe.

    The publisher is expected to be re-runnable -- a failed pointer write, or the
    same signed snapshot going to canary and then stable -- so identical content for
    an existing version returns the existing directory instead of failing.
    """
    publisher = Publisher(hub_settings)
    publisher.publish(_make_snapshot(tmp_path / "a", version=5, key=signing_key))
    before = publisher.public_snapshot_dir(5)
    assert before is not None

    # A second, byte-identical build of the same version.
    again = _make_snapshot(tmp_path / "b", version=5, key=signing_key)
    destination = publisher.publish(again)

    assert destination == before


# ---------------------------------------------------------------------------
# atomicity: the pointer is written last
# ---------------------------------------------------------------------------


def test_channel_pointer_written_last(
    hub_settings: HubSettings,
    signing_key: Ed25519PrivateKey,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """At the moment the snapshot is moved into place, the pointer must not exist.

    This asserts *ordering* rather than polling a race: the publisher's own
    ``_write_pointer`` is observed from inside the rename, so if the implementation
    ever wrote the pointer first the assertion fires deterministically.
    """
    publisher = Publisher(hub_settings)
    result = _make_snapshot(tmp_path / "build", version=1, key=signing_key)
    pointer_path = hub_settings.web_root / CHANNELS_DIR / "stable.json"

    real_replace = os.replace
    observed: list[bool] = []

    def _spy(src: object, dst: object, *args: object, **kwargs: object) -> None:
        destination = Path(str(dst))
        if destination.parent.name == SNAPSHOTS_DIR:
            # Moving the snapshot into the web root: no pointer may exist yet.
            observed.append(pointer_path.exists())
        real_replace(src, dst, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "replace", _spy)

    publisher.publish(result)

    assert observed == [False], "the channel pointer was written before the snapshot"
    assert pointer_path.is_file()


def test_failed_copy_leaves_previous_pointer_intact(
    hub_settings: HubSettings,
    signing_key: Ed25519PrivateKey,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A copy that dies mid-way keeps the old version live and leaves no garbage."""
    publisher = Publisher(hub_settings)
    build_root = tmp_path / "build"
    first = _make_snapshot(build_root, version=1, key=signing_key)
    publisher.publish(first)
    before = _read_pointer(hub_settings)

    second = _make_snapshot(build_root, version=2, key=signing_key, previous=1)

    def _explode(*args: object, **kwargs: object) -> None:
        raise OSError("simulated disk full")

    monkeypatch.setattr("pillar_hub.publisher.shutil.copyfile", _explode)

    with pytest.raises(OSError, match="simulated disk full"):
        publisher.publish(second)

    # The old pointer is untouched and still resolves to the old snapshot.
    assert _read_pointer(hub_settings) == before
    published = sorted(
        p.name for p in (hub_settings.web_root / SNAPSHOTS_DIR).iterdir() if p.is_dir()
    )
    assert len(published) == 1
    assert published[0].startswith("v000001-")

    # And no staging directory was left behind.
    leftovers = [
        entry.name
        for entry in hub_settings.web_root.iterdir()
        if entry.name.startswith(".staging-")
    ]
    assert leftovers == []


def test_pointer_write_is_atomic_no_temp_left(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    publisher = Publisher(hub_settings)
    publisher.publish(_make_snapshot(tmp_path / "build", version=1, key=signing_key))

    channels = list((hub_settings.web_root / CHANNELS_DIR).iterdir())
    assert [p.name for p in channels] == ["stable.json"]


# ---------------------------------------------------------------------------
# rollback
# ---------------------------------------------------------------------------


def test_rollback_points_channel_at_older_version(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    publisher = Publisher(hub_settings)
    build_root = tmp_path / "build"
    publisher.publish(_make_snapshot(build_root, version=1, key=signing_key))
    publisher.publish(_make_snapshot(build_root, version=2, key=signing_key, previous=1))

    assert _read_pointer(hub_settings)["latest"] == 2
    publisher.rollback("stable", 1)

    pointer = _read_pointer(hub_settings)
    assert pointer["latest"] == 1
    assert str(pointer["manifest"]).startswith(f"{SNAPSHOTS_DIR}/v000001-")


def test_rollback_to_missing_version_fails(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    publisher = Publisher(hub_settings)
    publisher.publish(_make_snapshot(tmp_path / "build", version=1, key=signing_key))

    with pytest.raises(PublishError, match="not published"):
        publisher.rollback("stable", 99)


def test_rollback_unknown_channel_fails(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    publisher = Publisher(hub_settings)
    publisher.publish(_make_snapshot(tmp_path / "build", version=1, key=signing_key))

    with pytest.raises(PublishError, match="unknown channel"):
        publisher.rollback("nightly", 1)


# ---------------------------------------------------------------------------
# prune
# ---------------------------------------------------------------------------


def _publish_versions(
    publisher: Publisher, build_root: Path, key: Ed25519PrivateKey, versions: list[int]
) -> None:
    previous: int | None = None
    for version in versions:
        result = _make_snapshot(
            build_root, version=version, key=key, previous=previous
        )
        publisher.publish(result)
        previous = version


def test_prune_keeps_the_newest_and_removes_the_rest(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    publisher = Publisher(hub_settings)
    _publish_versions(publisher, tmp_path / "build", signing_key, [1, 2, 3, 4, 5, 6, 7])

    removed = publisher.prune(keep=2)

    remaining = sorted(
        p.name for p in (hub_settings.web_root / SNAPSHOTS_DIR).iterdir() if p.is_dir()
    )
    # prune's documented rule: the `keep` most recent versions survive (6, 7), and
    # protection only ever adds -- 7 is newest, 6 is the `previous` of 7. So 1-5 go.
    assert removed == [1, 2, 3, 4, 5]
    assert [name[:7] for name in remaining] == ["v000006", "v000007"]
    # The channel pointer still resolves to a version that is on disk.
    pointer = _read_pointer(hub_settings)
    assert pointer["latest"] == 7
    assert publisher.public_snapshot_dir(7) is not None


def test_prune_never_removes_a_version_a_channel_points_at(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    """The channel pointer is authoritative, even for an old version."""
    publisher = Publisher(hub_settings)
    _publish_versions(publisher, tmp_path / "build", signing_key, [1, 2, 3, 4, 5, 6])
    publisher.rollback("stable", 1)

    removed = publisher.prune(keep=1)

    remaining = {
        p.name[:7] for p in (hub_settings.web_root / SNAPSHOTS_DIR).iterdir() if p.is_dir()
    }
    assert "v000001" in remaining, "pruned the version the channel points at"
    assert 1 not in removed
    # Whatever it removed must not be the pointer target either.
    assert _read_pointer(hub_settings)["latest"] == 1
    assert (hub_settings.web_root / CHANNELS_DIR / "stable.json").is_file()


def test_prune_never_removes_previous_of_latest(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    publisher = Publisher(hub_settings)
    _publish_versions(publisher, tmp_path / "build", signing_key, [1, 2, 3, 4, 5, 6, 7, 8])

    publisher.prune(keep=1)

    remaining = {
        p.name[:7] for p in (hub_settings.web_root / SNAPSHOTS_DIR).iterdir() if p.is_dir()
    }
    # v7 is the `previous` of the published v8 and must survive keep=1.
    assert "v000008" in remaining
    assert "v000007" in remaining


def test_prune_respects_every_channel(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    publisher = Publisher(hub_settings)
    build_root = tmp_path / "build"
    publisher.publish(_make_snapshot(build_root, version=1, key=signing_key), channel="canary")
    previous = 1
    for version in (2, 3, 4, 5):
        publisher.publish(
            _make_snapshot(build_root, version=version, key=signing_key, previous=previous),
            channel="stable",
        )
        previous = version

    publisher.prune(keep=1)

    remaining = {
        p.name[:7] for p in (hub_settings.web_root / SNAPSHOTS_DIR).iterdir() if p.is_dir()
    }
    assert "v000001" in remaining, "pruned the version the canary channel points at"


def test_prune_empty_web_root_returns_empty(
    hub_settings: HubSettings,
) -> None:
    assert Publisher(hub_settings).prune(keep=5) == []


def test_prune_rejects_zero_keep(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    publisher = Publisher(hub_settings)
    publisher.publish(_make_snapshot(tmp_path / "build", version=1, key=signing_key))

    with pytest.raises(PublishError, match="keep must be"):
        publisher.prune(keep=0)


# ---------------------------------------------------------------------------
# verified state after a publish/prune cycle
# ---------------------------------------------------------------------------


def test_published_snapshot_still_verifies_after_prune(
    hub_settings: HubSettings, signing_key: Ed25519PrivateKey, tmp_path: Path
) -> None:
    """The end-to-end promise: what is served is byte-identical to what was signed."""
    from pillar_common.bundle import load_public_keys, verify_snapshot_dir

    publisher = Publisher(hub_settings)
    _publish_versions(publisher, tmp_path / "build", signing_key, [1, 2, 3, 4, 5, 6, 7])
    publisher.prune(keep=1)

    pointer = _read_pointer(hub_settings)
    served = hub_settings.web_root / str(pointer["manifest"])
    manifest = verify_snapshot_dir(
        served.parent, load_public_keys(hub_settings.public_keys)
    )

    assert manifest.version == pointer["latest"]
    assert served.read_bytes() == (served.parent / MANIFEST_FILE).read_bytes()
    # And it is loadable through the public parser, not just on disk.
    assert load_manifest(served.read_bytes()).version == manifest.version


def test_publish_error_is_a_bundle_error() -> None:
    """The CLI catches BundleError, so the publisher's refusal must be one."""
    assert issubclass(PublishError, BundleError)
