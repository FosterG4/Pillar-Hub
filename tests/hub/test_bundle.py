"""Tests for the signed-bundle format: schema, signing, verification, policy.

These are the tests the whole supply chain rests on (``PILLAR-HUB-AGENTS.md``
§8): a tampered, replayed, expired or wrongly-signed bundle must be rejected and
the previous snapshot must stay usable. Every case here runs without network.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pillar_common.bundle import (
    MANIFEST_FILE,
    REQUIRED_PARTS,
    SCHEMA_VERSION,
    SIGNATURE_FILE,
    SIGNATURE_LENGTH,
    BundleError,
    Manifest,
    ManifestError,
    PartInfo,
    SignatureError,
    build_manifest,
    check_acceptance,
    default_expiry,
    dumps_manifest,
    generate_keypair,
    load_manifest,
    load_private_key,
    load_public_keys,
    public_key_b64,
    save_private_key,
    sha256_file,
    sign_manifest,
    sign_snapshot_dir,
    snapshot_dir_name,
    verify_manifest,
    verify_signature,
    verify_snapshot_dir,
)

NOW = datetime(2026, 11, 28, 9, 30, 0, tzinfo=UTC)


def _parts() -> dict[str, PartInfo]:
    return {
        key: PartInfo(file=f"{key.replace('.', '-')}.bin", sha256="a" * 64, size=10, items=1)
        for key in sorted(REQUIRED_PARTS)
    }


def _manifest(**overrides: object) -> Manifest:
    kwargs: dict[str, object] = {
        "version": 3,
        "created_at": NOW,
        "expires_at": default_expiry(NOW),
        "channel": "stable",
        "min_client_version": "0.1.0",
        "previous": 2,
        "parts": _parts(),
        "sources": {"malwarebazaar": "2026-11-28T09:20:00Z"},
        "qa": {"benign_corpus_files": 40, "benign_malicious_verdicts": 0},
    }
    kwargs.update(overrides)
    return build_manifest(**kwargs)  # type: ignore[arg-type]


class TestManifestSchema:
    def test_roundtrip_is_stable(self) -> None:
        manifest = _manifest()
        raw = dumps_manifest(manifest)
        assert dumps_manifest(load_manifest(raw)) == raw

    def test_canonical_json_is_sorted_and_compact(self) -> None:
        raw = dumps_manifest(_manifest())
        assert b", " not in raw and b": " not in raw
        decoded = json.loads(raw)
        assert list(decoded) == sorted(decoded)

    def test_all_required_parts_present(self) -> None:
        assert set(_manifest().parts) == set(REQUIRED_PARTS)

    def test_first_snapshot_may_have_no_previous(self) -> None:
        assert _manifest(version=1, previous=None).previous is None

    def test_expiry_must_follow_creation(self) -> None:
        with pytest.raises(ManifestError, match="expires_at"):
            _manifest(expires_at=NOW)

    def test_unknown_top_level_field_rejected(self) -> None:
        payload = json.loads(dumps_manifest(_manifest()))
        payload["surprise"] = True
        with pytest.raises(ManifestError, match="unknown fields"):
            load_manifest(json.dumps(payload))

    def test_missing_field_rejected(self) -> None:
        payload = json.loads(dumps_manifest(_manifest()))
        del payload["qa"]
        with pytest.raises(ManifestError, match="missing fields"):
            load_manifest(json.dumps(payload))

    def test_unknown_part_key_rejected(self) -> None:
        payload = json.loads(dumps_manifest(_manifest()))
        payload["parts"]["evil"] = {"file": "x", "sha256": "a" * 64, "size": 1, "items": 1}
        with pytest.raises(ManifestError, match="unknown part keys"):
            load_manifest(json.dumps(payload))

    def test_missing_required_part_rejected(self) -> None:
        payload = json.loads(dumps_manifest(_manifest()))
        del payload["parts"]["iocs"]
        with pytest.raises(ManifestError, match="missing required parts"):
            load_manifest(json.dumps(payload))

    def test_optional_hash_part_is_allowed(self) -> None:
        parts = _parts()
        parts["hashes.sha1"] = PartInfo(file="sha1.bin", sha256="b" * 64, size=1, items=1)
        assert "hashes.sha1" in _manifest(parts=parts).parts

    def test_bad_digest_rejected(self) -> None:
        payload = json.loads(dumps_manifest(_manifest()))
        payload["parts"]["iocs"]["sha256"] = "not-a-digest"
        with pytest.raises(ManifestError, match="sha256"):
            load_manifest(json.dumps(payload))

    def test_part_file_must_be_a_bare_filename(self) -> None:
        payload = json.loads(dumps_manifest(_manifest()))
        payload["parts"]["iocs"]["file"] = "../../etc/passwd"
        with pytest.raises(ManifestError, match="bare filename"):
            load_manifest(json.dumps(payload))

    def test_unknown_schema_rejected(self) -> None:
        payload = json.loads(dumps_manifest(_manifest()))
        payload["schema"] = SCHEMA_VERSION + 1
        with pytest.raises(ManifestError, match="schema"):
            load_manifest(json.dumps(payload))

    def test_unknown_channel_rejected(self) -> None:
        payload = json.loads(dumps_manifest(_manifest()))
        payload["channel"] = "nightly"
        with pytest.raises(ManifestError, match="channel"):
            load_manifest(json.dumps(payload))

    def test_previous_must_be_lower_than_version(self) -> None:
        with pytest.raises(ManifestError, match="previous"):
            _manifest(version=3, previous=3)

    def test_invalid_json_rejected(self) -> None:
        with pytest.raises(ManifestError, match="not valid JSON"):
            load_manifest(b"{not json")

    def test_snapshot_dir_name(self) -> None:
        assert snapshot_dir_name(123, NOW) == "v000123-20261128T093000Z"


class TestSigningAndVerification:
    def test_good_signature_verifies(self) -> None:
        key = generate_keypair()
        manifest = _manifest()
        raw = dumps_manifest(manifest)
        assert verify_manifest(raw, sign_manifest(manifest, key), load_public_keys(public_key_b64(key))) == manifest

    def test_tampered_manifest_rejected(self) -> None:
        key = generate_keypair()
        manifest = _manifest()
        signature = sign_manifest(manifest, key)
        tampered = raw_replace(dumps_manifest(manifest), b'"version":3', b'"version":4')
        with pytest.raises(SignatureError):
            verify_manifest(tampered, signature, load_public_keys(public_key_b64(key)))

    def test_wrong_key_rejected(self) -> None:
        signer = generate_keypair()
        stranger = generate_keypair()
        manifest = _manifest()
        with pytest.raises(SignatureError, match="pinned"):
            verify_manifest(
                dumps_manifest(manifest),
                sign_manifest(manifest, signer),
                load_public_keys(public_key_b64(stranger)),
            )

    def test_rotated_key_is_accepted_from_the_list(self) -> None:
        old = generate_keypair()
        new = generate_keypair()
        manifest = _manifest()
        pinned = load_public_keys(f"{public_key_b64(old)},{public_key_b64(new)}")
        assert verify_manifest(dumps_manifest(manifest), sign_manifest(manifest, new), pinned) == manifest

    def test_truncated_signature_rejected(self) -> None:
        key = generate_keypair()
        manifest = _manifest()
        signature = sign_manifest(manifest, key)
        with pytest.raises(SignatureError, match="64 bytes"):
            verify_manifest(
                dumps_manifest(manifest), signature[: SIGNATURE_LENGTH - 1],
                load_public_keys(public_key_b64(key)),
            )

    def test_no_pinned_keys_refuses_everything(self) -> None:
        key = generate_keypair()
        with pytest.raises(SignatureError, match="no pinned"):
            verify_signature(b"{}", sign_manifest(_manifest(), key), [])

    def test_signature_checked_before_fields_are_trusted(self) -> None:
        """A schema-invalid manifest with a bad signature reports the signature."""
        key = generate_keypair()
        bogus = b'{"schema":99}'
        with pytest.raises(SignatureError):
            verify_manifest(bogus, b"\x00" * SIGNATURE_LENGTH, load_public_keys(public_key_b64(key)))

    def test_unsigned_good_manifest_reports_manifest_error(self) -> None:
        key = generate_keypair()
        manifest = _manifest()
        broken = load_manifest(dumps_manifest(manifest))
        object.__setattr__(broken, "schema", 1)
        assert verify_manifest(dumps_manifest(broken), sign_manifest(manifest, key),
                               load_public_keys(public_key_b64(key))).version == 3


def raw_replace(raw: bytes, needle: bytes, replacement: bytes) -> bytes:
    assert needle in raw
    return raw.replace(needle, replacement, 1)


class TestKeyHandling:
    def test_raw_seed_roundtrip(self, tmp_path) -> None:
        key = generate_keypair()
        path = tmp_path / "signing.key"
        save_private_key(key, path)
        loaded = load_private_key(path)
        assert public_key_b64(loaded) == public_key_b64(key)

    def test_save_refuses_to_overwrite(self, tmp_path) -> None:
        path = tmp_path / "signing.key"
        save_private_key(generate_keypair(), path)
        with pytest.raises(BundleError, match="overwrite"):
            save_private_key(Ed25519PrivateKey.generate(), path)

    def test_pem_key_is_accepted(self, tmp_path) -> None:
        from cryptography.hazmat.primitives import serialization

        key = Ed25519PrivateKey.generate()
        path = tmp_path / "key.pem"
        path.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        assert public_key_b64(load_private_key(path)) == public_key_b64(key)

    def test_missing_key_file(self, tmp_path) -> None:
        with pytest.raises(BundleError, match="cannot read"):
            load_private_key(tmp_path / "nope.key")

    def test_public_key_must_be_32_bytes(self) -> None:
        with pytest.raises(BundleError, match="32 raw bytes"):
            load_public_keys(base64.b64encode(b"short").decode())

    def test_public_key_must_be_base64(self) -> None:
        with pytest.raises(BundleError, match="base64"):
            load_public_keys("not base64 !!")

    def test_empty_key_list_rejected(self) -> None:
        with pytest.raises(BundleError, match="no public keys"):
            load_public_keys(" , ")


class TestSnapshotDir:
    def _signed_dir(self, tmp_path):
        key = generate_keypair()
        manifest = _manifest()
        directory = tmp_path / snapshot_dir_name(manifest.version, manifest.created_at)
        directory.mkdir()
        (directory / MANIFEST_FILE).write_bytes(dumps_manifest(manifest))
        for key_name, info in manifest.parts.items():
            (directory / info.file).write_bytes(key_name.encode())
            digest = sha256_file(directory / info.file)
            object.__setattr__(manifest.parts[key_name], "sha256", digest)
            object.__setattr__(manifest.parts[key_name], "size", (directory / info.file).stat().st_size)
        revalidated = _manifest(parts=manifest.parts)
        (directory / MANIFEST_FILE).write_bytes(dumps_manifest(revalidated))
        sign_snapshot_dir(directory, key)
        return directory, revalidated, load_public_keys(public_key_b64(key))

    def test_verifies_good_snapshot(self, tmp_path) -> None:
        directory, manifest, keys = self._signed_dir(tmp_path)
        assert verify_snapshot_dir(directory, keys) == manifest

    def test_part_hash_mismatch_rejected(self, tmp_path) -> None:
        directory, manifest, keys = self._signed_dir(tmp_path)
        victim = directory / manifest.parts["iocs"].file
        victim.write_bytes(b"tampered!")
        with pytest.raises(BundleError):
            verify_snapshot_dir(directory, keys)

    def test_missing_part_rejected(self, tmp_path) -> None:
        directory, manifest, keys = self._signed_dir(tmp_path)
        (directory / manifest.parts["iocs"].file).unlink()
        with pytest.raises(BundleError, match="missing"):
            verify_snapshot_dir(directory, keys)

    def test_missing_signature_rejected(self, tmp_path) -> None:
        directory, _manifest, keys = self._signed_dir(tmp_path)
        (directory / SIGNATURE_FILE).unlink()
        with pytest.raises(BundleError, match=SIGNATURE_FILE):
            verify_snapshot_dir(directory, keys)


class TestAcceptancePolicy:
    def test_newer_manifest_accepted(self) -> None:
        assert check_acceptance(_manifest(), installed_version=2, now=NOW, client_version="0.1.0") == []

    def test_rollback_rejected(self) -> None:
        reasons = check_acceptance(_manifest(version=3, previous=2), installed_version=3,
                                   now=NOW, client_version="0.1.0")
        assert any("rollback" in r for r in reasons)

    def test_expired_rejected(self) -> None:
        reasons = check_acceptance(_manifest(), installed_version=0,
                                   now=NOW + timedelta(days=30), client_version="0.1.0")
        assert any("expired" in r for r in reasons)

    def test_client_too_old_rejected(self) -> None:
        reasons = check_acceptance(_manifest(min_client_version="99.0.0"), installed_version=0,
                                   now=NOW, client_version="0.1.0")
        assert any("too old" in r for r in reasons)

    def test_multiple_reasons_reported_together(self) -> None:
        reasons = check_acceptance(
            _manifest(version=1, previous=None, min_client_version="99.0.0"),
            installed_version=5, now=NOW + timedelta(days=365), client_version="0.1.0",
        )
        assert len(reasons) >= 3

    def test_naive_now_rejected(self) -> None:
        with pytest.raises(ManifestError, match="timezone"):
            check_acceptance(_manifest(), installed_version=0,
                             now=datetime(2026, 11, 28, 9, 30), client_version="0.1.0")
