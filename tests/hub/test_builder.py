"""Tests for the snapshot builder.

The builder is where the hub's *state* becomes the bytes every client downloads,
so these tests pin the three properties that hurt when they break:

* **Determinism** (spec §8) -- two builds of the same cache must produce
  byte-identical part files, otherwise a rebuild after a failed publish hands
  out different hashes for identical data and every client re-downloads;
* **Provenance** (spec §3.2) -- the IOC stream keeps each indicator's original
  source, so a client's feed-health view stays truthful;
* **Immutability** -- a version that already exists is never overwritten, and a
  snapshot with no ``manifest.sig`` is what the builder produces (signing is a
  separate offline step, so the builder must not need or touch the key).

Everything runs against a ``tmp_path`` cache and a tiny local rule pack; no
network, no real malware, no real credentials.
"""

from __future__ import annotations

import io
import json
import tarfile
from datetime import UTC, datetime
from pathlib import Path

import pytest
import zstandard

from pillar_common import bundle
from pillar_common.bundle import PART_KEYS, REQUIRED_PARTS, BundleError, Manifest
from pillar_hub._vendor.intel.cache import Indicator, IntelCache
from pillar_hub._vendor.waf.supervised import SupervisedModel
from pillar_hub.builder import (
    HASH_DIGEST_BYTES,
    PART_FILES,
    Builder,
    BuilderError,
    build_yara_tar,
    existing_versions,
    ioc_lines,
    load_waf_source,
    pack_hash_block,
    sources_from_cache,
    supervised_model_bytes,
)
from pillar_hub.rules_convert import ConversionError
from pillar_hub.settings import HubSettings
from tests.hub.conftest import SAMPLE_PACK, sha256_hex, write_rule_pack


def _settings(
    tmp_path: Path, *, waf_source: Path | None = None, yara_dir: Path | None = None
) -> HubSettings:
    settings = HubSettings(
        state_dir=tmp_path / "state",
        web_root=tmp_path / "www",
        build_root=tmp_path / "builds",
        waf_rules_source=waf_source,
        yara_rules_dir=yara_dir,
        _env_file=None,
    )
    settings.ensure_dirs()
    return settings


def _builder(tmp_path: Path, **kwargs: object) -> tuple[Builder, IntelCache]:
    settings = _settings(
        tmp_path,
        waf_source=kwargs.get("waf_source"),  # type: ignore[arg-type]
        yara_dir=kwargs.get("yara_dir"),  # type: ignore[arg-type]
    )
    cache = IntelCache(settings.resolved_cache_db)
    return Builder(settings, cache), cache


def _decompress(data: bytes) -> bytes:
    return zstandard.ZstdDecompressor().decompress(data, max_output_size=64 * 1024 * 1024)


def _part_bytes(result: object, key: str) -> bytes:
    manifest: Manifest = result.manifest  # type: ignore[attr-defined]
    return (result.snapshot_dir / manifest.parts[key].file).read_bytes()  # type: ignore[attr-defined]


# --------------------------------------------------------------------------
# part content helpers
# --------------------------------------------------------------------------


class TestPackHashBlock:
    def test_packs_sorted_raw_digests(self):
        values = [sha256_hex("b"), sha256_hex("a")]
        block = pack_hash_block(values, "sha256")
        assert len(block) == 2 * HASH_DIGEST_BYTES["sha256"]
        digests = [block[i : i + 32] for i in range(0, len(block), 32)]
        assert digests == sorted(digests)

    def test_deduplicates(self):
        value = sha256_hex("same")
        assert pack_hash_block([value, value, value], "sha256") == pack_hash_block(
            [value], "sha256"
        )

    def test_lowercases_so_the_client_lookup_can_match(self):
        """The client lowercases its lookup; an upper-case block never matches."""
        lower = sha256_hex("mixed").lower()
        assert pack_hash_block([lower.upper()], "sha256") == pack_hash_block(
            [lower], "sha256"
        )

    def test_empty_input_is_an_empty_block(self):
        assert pack_hash_block([], "sha256") == b""

    def test_sha1_and_md5_widths(self):
        assert len(pack_hash_block([], "sha1")) == 0
        value = "a" * 40
        assert len(pack_hash_block([value], "sha1")) == 20
        assert len(pack_hash_block(["b" * 32], "md5")) == 16

    def test_malformed_values_are_dropped(self):
        block = pack_hash_block(["not-a-hash", sha256_hex("good")], "sha256")
        assert len(block) == 32

    def test_unknown_hash_type_is_rejected(self):
        with pytest.raises(BuilderError, match="unknown hash type"):
            pack_hash_block([], "crc32")

    def test_output_is_order_independent(self):
        values = [sha256_hex(str(i)) for i in range(20)]
        assert pack_hash_block(values, "sha256") == pack_hash_block(
            list(reversed(values)), "sha256"
        )


class TestIocLines:
    def test_preserves_original_provenance(self):
        rows = [
            ("1.2.3.4", "ipv4", "otx", "pulse-1"),
            ("evil.example", "domain", "urlhaus", None),
        ]
        payload, count = ioc_lines(rows)
        assert count == 2
        records = [json.loads(line) for line in payload.decode().splitlines()]
        assert records[0] == {"v": "1.2.3.4", "t": "ipv4", "s": "otx", "r": "pulse-1"}
        # A missing ref is "" so the line shape is fixed for the client parser.
        assert records[1] == {
            "v": "evil.example",
            "t": "domain",
            "s": "urlhaus",
            "r": "",
        }

    def test_does_not_relabel_sources(self):
        rows = [(f"h{i}.example", "hostname", "otx", f"r{i}") for i in range(5)]
        payload, _count = ioc_lines(rows)
        assert b"hub" not in payload
        assert payload.count(b'"s":"otx"') == 5

    def test_empty_input_is_empty(self):
        assert ioc_lines([]) == (b"", 0)

    def test_is_newline_terminated(self):
        payload, _count = ioc_lines([("x.example", "domain", "otx", None)])
        assert payload.endswith(b"\n")

    def test_is_deterministic(self):
        rows = [("x.example", "domain", "otx", None)]
        assert ioc_lines(rows) == ioc_lines(rows)


class TestYaraTar:
    def test_flat_sorted_members_with_zero_mtime(self, yara_rules_dir: Path):
        """``mtime=0`` and sorted order are what make the part reproducible."""
        payload, count = build_yara_tar(yara_rules_dir)
        assert count == 1
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
            members = archive.getmembers()
        assert [m.name for m in members] == ["test_rule.yar"]
        for member in members:
            assert member.mtime == 0
            assert member.uid == 0 and member.gid == 0
            assert member.uname == "" and member.gname == ""

    def test_nested_rules_are_flattened(self, tmp_path: Path):
        """A nested rule must not put a path (or ``..``) inside the archive."""
        rules = tmp_path / "rules"
        (rules / "sub").mkdir(parents=True)
        (rules / "sub" / "nested.yar").write_text("rule A { condition: false }", "utf-8")
        payload, count = build_yara_tar(rules)
        assert count == 1
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
            assert [m.name for m in archive.getmembers()] == ["nested.yar"]

    def test_non_yara_files_are_ignored(self, tmp_path: Path):
        rules = tmp_path / "rules"
        rules.mkdir()
        (rules / "rule.yar").write_text("rule A { condition: false }", "utf-8")
        (rules / "notes.txt").write_text("not a rule", "utf-8")
        (rules / "image.png").write_bytes(b"\x89PNG")
        assert build_yara_tar(rules)[1] == 1

    def test_yara_suffix_is_accepted(self, tmp_path: Path):
        rules = tmp_path / "rules"
        rules.mkdir()
        (rules / "rule.yara").write_text("rule A { condition: false }", "utf-8")
        assert build_yara_tar(rules)[1] == 1

    def test_missing_directory_is_an_empty_valid_tar(self, tmp_path: Path):
        """No rules yields an *empty tar*, not a zero-byte file.

        A zero-byte payload is not a tar at all, so every client would have to
        special-case "the part is empty"; an empty tar extracts to zero members
        with the ordinary code path.
        """
        payload, count = build_yara_tar(tmp_path / "absent")
        assert count == 0
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
            assert archive.getmembers() == []

    def test_is_byte_identical_across_calls(self, yara_rules_dir: Path):
        assert build_yara_tar(yara_rules_dir) == build_yara_tar(yara_rules_dir)

    def test_member_order_does_not_depend_on_listing_order(self, tmp_path: Path):
        rules = tmp_path / "rules"
        rules.mkdir()
        for name in ("z.yar", "a.yar", "m.yar"):
            (rules / name).write_text(f"rule {name[0].upper()} {{ condition: false }}")
        payload, count = build_yara_tar(rules)
        assert count == 3
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
            assert [m.name for m in archive.getmembers()] == ["a.yar", "m.yar", "z.yar"]


class TestSupervisedModelBytes:
    def test_seed_model_has_no_build_timestamp(self):
        """A wall-clock stamp here would make identical builds differ."""
        payload, items = supervised_model_bytes(None)
        model = json.loads(payload)
        assert model["metadata"]["trained_at"] is None
        assert model["kind"] == "pillar-waf-supervised"
        assert model["format_version"] == 1
        assert items == len(model["weights"])

    def test_seed_model_is_deterministic(self):
        assert supervised_model_bytes(None) == supervised_model_bytes(None)

    def test_weights_are_sorted_pairs(self):
        payload, _items = supervised_model_bytes(None)
        weights = json.loads(payload)["weights"]
        assert all(len(pair) == 2 for pair in weights)
        assert [pair[0] for pair in weights] == sorted(pair[0] for pair in weights)

    def test_round_trips_through_the_client_loader(self, tmp_path: Path):
        payload, _items = supervised_model_bytes(None)
        path = tmp_path / "model.json"
        path.write_bytes(payload)
        model = SupervisedModel.load(path)
        assert model.hash_dim > 0
        assert model.weights

    def test_operator_model_is_reserialized_canonically(self, tmp_path: Path):
        # Build a real model file through the client's own save().
        source = tmp_path / "operator-model.json"
        from pillar_hub._vendor.waf.supervised import build_seed_model

        build_seed_model().save(source)
        payload, items = supervised_model_bytes(source)
        assert items > 0
        assert payload == payload.strip()  # compact, no trailing whitespace
        assert json.loads(payload)["weights"] == json.loads(
            source.read_text(encoding="utf-8")
        )["weights"]

    def test_unreadable_model_fails_closed(self, tmp_path: Path):
        bad = tmp_path / "bad.json"
        bad.write_text("{not a model", encoding="utf-8")
        with pytest.raises(BuilderError, match="not loadable"):
            supervised_model_bytes(bad)

    def test_missing_model_falls_back_to_the_seed(self, tmp_path: Path):
        payload, items = supervised_model_bytes(tmp_path / "absent.json")
        assert items > 0 and payload


def _write_model(path: Path, payload: bytes) -> Path:
    path.write_bytes(payload)
    return path


class TestWafSource:
    def test_single_file_pack(self, tmp_path: Path):
        raw, pack = load_waf_source(write_rule_pack(tmp_path / "rules.json"))
        assert raw["name"] == SAMPLE_PACK["name"]
        assert len(pack.rules) == 2

    def test_merged_directory_pack(self, tmp_path: Path):
        folder = tmp_path / "rules.d"
        folder.mkdir()
        write_rule_pack(
            folder / "01-base.json",
            {"name": "base", "version": "1", "rules": [_rule("A-1")]},
        )
        write_rule_pack(
            folder / "02-extra.json",
            {"name": "extra", "version": "1", "rules": [_rule("B-1")]},
        )
        raw, pack = load_waf_source(folder)
        assert [rule.id for rule in pack.rules] == ["A-1", "B-1"]
        assert [entry["id"] for entry in raw["rules"]] == ["A-1", "B-1"]

    def test_duplicate_ids_keep_the_first(self, tmp_path: Path):
        folder = tmp_path / "rules.d"
        folder.mkdir()
        write_rule_pack(
            folder / "01.json", {"name": "a", "version": "1", "rules": [_rule("DUP")]}
        )
        write_rule_pack(
            folder / "02.json", {"name": "b", "version": "1", "rules": [_rule("DUP")]}
        )
        _raw, pack = load_waf_source(folder)
        assert [rule.id for rule in pack.rules] == ["DUP"]

    def test_empty_directory_is_rejected(self, tmp_path: Path):
        folder = tmp_path / "rules.d"
        folder.mkdir()
        with pytest.raises(BuilderError, match="no .*json pack"):
            load_waf_source(folder)

    def test_broken_pack_in_a_directory_fails_the_build(self, tmp_path: Path):
        """One broken pack must not silently contribute nothing."""
        folder = tmp_path / "rules.d"
        folder.mkdir()
        (folder / "01-bad.json").write_text("{", encoding="utf-8")
        with pytest.raises(BuilderError, match="invalid"):
            load_waf_source(folder)

    def test_invalid_single_file(self, tmp_path: Path):
        path = tmp_path / "bad.json"
        path.write_text("[]", encoding="utf-8")
        with pytest.raises(BuilderError, match="JSON object"):
            load_waf_source(path)


def _rule(rule_id: str) -> dict[str, object]:
    return {
        "id": rule_id,
        "severity": "high",
        "action": "block",
        "targets": ["GET"],
        "pattern": "evil",
        "flags": "",
        "description": "test rule",
        "tags": ["test"],
    }


class TestSourcesFromCache:
    def test_maps_feeds_to_iso_timestamps(self, tmp_path: Path):
        settings = _settings(tmp_path)
        cache = IntelCache(settings.resolved_cache_db)
        cache.mark_synced("malwarebazaar", 5)
        sources = sources_from_cache(cache)
        assert set(sources) == {"malwarebazaar"}
        assert sources["malwarebazaar"].endswith("Z")
        datetime.strptime(sources["malwarebazaar"], "%Y-%m-%dT%H:%M:%SZ")
        cache.close()

    def test_empty_cache_has_no_sources(self, tmp_path: Path):
        settings = _settings(tmp_path)
        cache = IntelCache(settings.resolved_cache_db)
        assert sources_from_cache(cache) == {}
        cache.close()


class TestExistingVersions:
    def test_reads_versions_from_directory_names(self, tmp_path: Path):
        snapshots = tmp_path / "snapshots"
        for version in (3, 1, 2):
            created = datetime(2026, 11, 28, 9, 30, tzinfo=UTC)
            (snapshots / bundle.snapshot_dir_name(version, created)).mkdir(parents=True)
        assert existing_versions(tmp_path) == [1, 2, 3]

    def test_ignores_unparseable_names(self, tmp_path: Path):
        snapshots = tmp_path / "snapshots"
        snapshots.mkdir(parents=True)
        (snapshots / "manual-backup").mkdir()
        (snapshots / "v000002-20261128T093000Z").mkdir()
        assert existing_versions(tmp_path) == [2]

    def test_missing_root_is_empty(self, tmp_path: Path):
        assert existing_versions(tmp_path / "absent") == []


# --------------------------------------------------------------------------
# the build itself
# --------------------------------------------------------------------------


class TestBuild:
    def test_writes_the_required_parts(self, tmp_path: Path):
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        result = builder.build(version=1)
        on_disk = {path.name for path in result.snapshot_dir.iterdir()}
        assert {PART_FILES[key] for key in REQUIRED_PARTS} <= on_disk
        assert bundle.MANIFEST_FILE in on_disk
        assert set(result.manifest.parts) <= PART_KEYS
        assert REQUIRED_PARTS <= set(result.manifest.parts)
        cache.close()

    def test_no_signature_is_written(self, tmp_path: Path):
        """Signing is an offline step; the builder must not produce a .sig."""
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        result = builder.build(version=1)
        assert not (result.snapshot_dir / bundle.SIGNATURE_FILE).exists()
        cache.close()

    def test_directory_name_and_manifest_agree(self, tmp_path: Path):
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        result = builder.build(version=7)
        assert result.snapshot_dir.name == bundle.snapshot_dir_name(
            7, result.manifest.created_at
        )
        assert result.snapshot_dir.name.startswith("v000007-")
        cache.close()

    def test_expiry_comes_from_the_ttl(self, tmp_path: Path):
        settings = _settings(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        settings = settings.model_copy(update={"snapshot_ttl_hours": 48})
        cache = IntelCache(settings.resolved_cache_db)
        result = Builder(settings, cache).build(version=1)
        delta = result.manifest.expires_at - result.manifest.created_at
        assert delta.total_seconds() == 48 * 3600
        cache.close()

    def test_channel_is_recorded(self, tmp_path: Path):
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        assert builder.build(version=1, channel="canary").manifest.channel == "canary"
        cache.close()

    def test_unknown_channel_is_rejected(self, tmp_path: Path):
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        with pytest.raises(BuilderError, match="unknown channel"):
            builder.build(version=1, channel="beta")
        cache.close()

    def test_version_zero_is_rejected(self, tmp_path: Path):
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        with pytest.raises(BuilderError, match="version must be >= 1"):
            builder.build(version=0)
        cache.close()

    def test_refuses_to_overwrite_an_existing_version(self, tmp_path: Path):
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        builder.build(version=1)
        with pytest.raises(BuilderError, match="refusing to overwrite"):
            builder.build(version=1)
        cache.close()

    def test_previous_is_the_highest_lower_version(self, tmp_path: Path):
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        assert builder.build(version=1).manifest.previous is None
        assert builder.build(version=2).manifest.previous == 1
        assert builder.build(version=5).manifest.previous == 2
        cache.close()

    def test_empty_cache_still_builds(self, tmp_path: Path):
        """An empty cache is a valid snapshot: the hub may start before feeds do."""
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        result = builder.build(version=1)
        assert result.manifest.parts["hashes.sha256"].items == 0
        assert result.manifest.parts["iocs"].items == 0
        assert result.manifest.sources == {}
        cache.close()

    def test_manifest_is_written_canonically(self, tmp_path: Path):
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        result = builder.build(version=1)
        raw = (result.snapshot_dir / bundle.MANIFEST_FILE).read_bytes()
        assert raw == bundle.dumps_manifest(result.manifest)
        assert bundle.load_manifest(raw).version == 1
        cache.close()

    def test_part_sizes_match_the_manifest(self, tmp_path: Path):
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        result = builder.build(version=1)
        for key, size in result.part_sizes.items():
            assert result.manifest.parts[key].size == size
            assert (result.snapshot_dir / result.manifest.parts[key].file).stat().st_size == size
        cache.close()

    def test_output_root_override(self, tmp_path: Path):
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        other = tmp_path / "elsewhere"
        result = builder.build(version=1, output_root=other)
        assert result.snapshot_dir.parent == other / "snapshots"
        cache.close()

    def test_staging_directory_is_not_left_behind(self, tmp_path: Path):
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        result = builder.build(version=1)
        leftovers = [
            path.name
            for path in result.snapshot_dir.parent.iterdir()
            if path.name.startswith(".staging")
        ]
        assert leftovers == []
        cache.close()

    def test_missing_waf_source_fails_the_build(self, tmp_path: Path):
        builder, cache = _builder(tmp_path, waf_source=tmp_path / "absent.json")
        with pytest.raises(BuilderError, match="cannot read WAF rule source"):
            builder.build(version=1)
        cache.close()

    def test_unrepresentable_waf_rule_fails_the_build(self, tmp_path: Path):
        """A rule that cannot be expressed in the line format must not ship.

        The invariant: such a rule aborts the build outright and never leaves a
        half-built or rule-less snapshot behind.
        """
        bad = write_rule_pack(
            tmp_path / "w.json",
            {"name": "p", "version": "1", "rules": [_rule("#COMMENT-ID")]},
        )
        builder, cache = _builder(tmp_path, waf_source=bad)
        with pytest.raises(BuilderError):
            builder.build(version=1)
        assert existing_versions(tmp_path / "builds") == []
        assert list((tmp_path / "builds" / "snapshots").iterdir()) == []
        cache.close()

    def test_conversion_error_is_a_build_failure(self):
        """A caller catching the bundle/build hierarchy also catches conversion."""
        assert issubclass(ConversionError, BundleError)
        assert issubclass(BuilderError, BundleError)


class TestBuildContent:
    def test_hash_part_is_sorted_deduplicated_raw_bytes(self, tmp_path: Path):
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        values = [sha256_hex(str(i)) for i in range(5)]
        cache.upsert_many(
            [Indicator(value=value, itype="sha256", source="malwarebazaar") for value in values]
        )
        cache.upsert_many(
            [Indicator(value=values[0], itype="sha256", source="otx")]
        )  # duplicate value, different source
        result = builder.build(version=1)
        block = _decompress(_part_bytes(result, "hashes.sha256"))
        assert result.manifest.parts["hashes.sha256"].items == 5
        assert len(block) == 5 * 32
        assert [block[i : i + 32] for i in range(0, len(block), 32)] == sorted(
            bytes.fromhex(value) for value in values
        )
        cache.close()

    def test_optional_hash_parts_only_when_data_exists(self, tmp_path: Path):
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        result = builder.build(version=1)
        assert "hashes.sha1" not in result.manifest.parts
        assert "hashes.md5" not in result.manifest.parts
        cache.close()

    def test_sha1_part_is_built_when_the_cache_has_sha1(self, tmp_path: Path):
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        cache.upsert_many(
            [Indicator(value="a" * 40, itype="sha1", source="malwarebazaar")]
        )
        result = builder.build(version=1)
        assert result.manifest.parts["hashes.sha1"].items == 1
        assert len(_decompress(_part_bytes(result, "hashes.sha1"))) == 20
        cache.close()

    def test_ioc_part_excludes_hash_itypes(self, tmp_path: Path):
        """The IOC stream never carries hash rows, whatever the allow-list says."""
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        cache.upsert_many(
            [Indicator(value=sha256_hex("h"), itype="sha256", source="malwarebazaar")]
        )
        cache.upsert_many(
            [Indicator(value="https://x.example/p.php", itype="url", source="otx", source_ref="p1")]
        )
        result = builder.build(version=1)
        lines = _decompress(_part_bytes(result, "iocs")).decode().splitlines()
        assert len(lines) == 1
        assert json.loads(lines[0]) == {
            "v": "https://x.example/p.php",
            "t": "url",
            "s": "otx",
            "r": "p1",
        }
        cache.close()

    def test_ioc_part_narrows_to_configured_types_by_default(self, tmp_path: Path):
        """``ipv4``/``domain``/``hostname`` are dropped by default (audit §4.2).

        The client has no matcher for them, so they were pure payload. This is a
        deliberate default change, and it is configurable, not hardcoded.
        """
        settings = HubSettings(
            state_dir=tmp_path / "state",
            build_root=tmp_path / "builds",
            waf_rules_source=write_rule_pack(tmp_path / "w.json"),
            qa_benign_corpus_dir=tmp_path / "corpus",
        )
        (tmp_path / "corpus").mkdir(exist_ok=True)
        cache = IntelCache(tmp_path / "state" / "hub.db")
        cache.upsert_many(
            [Indicator(value="1.2.3.4", itype="ipv4", source="otx")]
            + [Indicator(value="d.example", itype="domain", source="otx")]
            + [Indicator(value="h.example", itype="hostname", source="otx")]
            + [Indicator(value="https://u.example/x.php", itype="url", source="urlhaus")]
        )
        result = Builder(settings, cache).build(version=1)
        records = [
            json.loads(line)
            for line in _decompress(_part_bytes(result, "iocs")).decode().splitlines()
        ]
        assert [record["t"] for record in records] == ["url"]
        assert result.manifest.parts["iocs"].items == 1
        cache.close()

    def test_ioc_types_setting_is_the_escape_hatch(self, tmp_path: Path):
        """An operator can restore the old behaviour with one setting."""
        settings = HubSettings(
            state_dir=tmp_path / "state",
            build_root=tmp_path / "builds",
            waf_rules_source=write_rule_pack(tmp_path / "w.json"),
            qa_benign_corpus_dir=tmp_path / "corpus",
            ioc_types="url,domain",
        )
        (tmp_path / "corpus").mkdir(exist_ok=True)
        cache = IntelCache(tmp_path / "state" / "hub.db")
        cache.upsert_many(
            [Indicator(value="1.2.3.4", itype="ipv4", source="otx")]
            + [Indicator(value="d.example", itype="domain", source="otx")]
            + [Indicator(value="https://u.example/x.php", itype="url", source="urlhaus")]
        )
        result = Builder(settings, cache).build(version=1)
        records = [
            json.loads(line)
            for line in _decompress(_part_bytes(result, "iocs")).decode().splitlines()
        ]
        assert sorted(record["t"] for record in records) == ["domain", "url"]
        assert result.manifest.parts["iocs"].items == 2
        cache.close()

    def test_ioc_provenance_is_preserved_per_source(self, tmp_path: Path):
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        cache.upsert_many(
            [Indicator(value=f"https://u{i}.example/a.php", itype="url", source="otx") for i in range(2)]
        )
        cache.upsert_many(
            [Indicator(value=f"https://v{i}.example/b.php", itype="url", source="urlhaus") for i in range(3)]
        )
        result = builder.build(version=1)
        records = [
            json.loads(line)
            for line in _decompress(_part_bytes(result, "iocs")).decode().splitlines()
        ]
        assert {record["s"] for record in records} == {"otx", "urlhaus"}
        assert result.manifest.parts["iocs"].items == 5
        cache.close()

    def test_yara_part_is_a_flat_tar(self, tmp_path: Path):
        rules = tmp_path / "yara"
        rules.mkdir()
        (rules / "a.yar").write_text("rule A { condition: false }", "utf-8")
        builder, cache = _builder(
            tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"), yara_dir=rules
        )
        result = builder.build(version=1)
        payload = _decompress(_part_bytes(result, "yara-rules"))
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
            assert [member.name for member in archive.getmembers()] == ["a.yar"]
        assert result.manifest.parts["yara-rules"].items == 1
        cache.close()

    def test_waf_parts_are_generated_from_the_json(self, tmp_path: Path):
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        result = builder.build(version=1)
        from pillar_hub._vendor.waf.rules import RulePack

        pack = RulePack.load(result.snapshot_dir / "waf-rules.json")
        txt = (result.snapshot_dir / "waf-rules.txt").read_text(encoding="utf-8")
        from pillar_hub.rules_convert import equivalence_report

        assert equivalence_report(pack, txt) == []
        assert result.manifest.parts["waf-rules"].items == len(pack.rules)
        assert result.manifest.parts["waf-rules-c"].items == len(pack.rules)
        cache.close()

    def test_ml_part_loads_as_a_supervised_model(self, tmp_path: Path):
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        result = builder.build(version=1)
        model = SupervisedModel.load(result.snapshot_dir / "ml-supervised.json")
        assert model.weights
        assert result.manifest.parts["ml-supervised"].items == len(model.weights)
        cache.close()

    def test_qa_block_records_the_corpus_measurement(self, tmp_path: Path):
        corpus = tmp_path / "corpus"
        corpus.mkdir()
        (corpus / "benign.php").write_text("<?php echo 'hello';", encoding="utf-8")
        settings = _settings(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        settings = settings.model_copy(update={"qa_benign_corpus_dir": corpus})
        cache = IntelCache(settings.resolved_cache_db)
        result = Builder(settings, cache).build(version=1)
        assert result.manifest.qa["benign_corpus_files"] == 1
        assert result.manifest.qa["benign_malicious_verdicts"] == 0
        assert result.manifest.qa["builder_version"]
        assert "rule_count" in result.manifest.qa
        cache.close()

    def test_sources_come_from_sync_state(self, tmp_path: Path):
        builder, cache = _builder(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        cache.mark_synced("malwarebazaar", 10)
        cache.mark_synced("otx", 4)
        result = builder.build(version=1)
        assert set(result.manifest.sources) == {"malwarebazaar", "otx"}
        cache.close()


class TestDeterminism:
    """Spec §8: same input cache -> byte-identical parts."""

    def test_two_builds_produce_identical_parts(self, tmp_path: Path):
        settings = _settings(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        cache = IntelCache(settings.resolved_cache_db)
        cache.upsert_many(
            [Indicator(value=sha256_hex(str(i)), itype="sha256", source="malwarebazaar")
             for i in range(10)]
        )
        cache.upsert_many(
            [Indicator(value=f"d{i}.example", itype="domain", source="otx", source_ref=f"r{i}")
             for i in range(4)]
        )
        builder = Builder(settings, cache)
        first = builder.build(version=1, output_root=tmp_path / "a")
        second = builder.build(version=1, output_root=tmp_path / "b")

        for key in sorted(first.manifest.parts):
            assert _part_bytes(first, key) == _part_bytes(second, key), (
                f"part {key} is not reproducible"
            )
            assert first.manifest.parts[key].sha256 == second.manifest.parts[key].sha256
        cache.close()

    def test_insertion_order_does_not_change_the_parts(self, tmp_path: Path):
        """A cache filled in another order must describe the same bundle."""
        values = [sha256_hex(str(i)) for i in range(8)]

        def build_with(order: list[str], root: Path) -> dict[str, bytes]:
            settings = _settings(root, waf_source=write_rule_pack(root / "w.json"))
            cache = IntelCache(settings.resolved_cache_db)
            cache.upsert_many(
                [Indicator(value=value, itype="sha256", source="malwarebazaar")
                 for value in order]
            )
            result = Builder(settings, cache).build(version=1)
            cache.close()
            return {key: _part_bytes(result, key) for key in result.manifest.parts}

        forward = build_with(values, tmp_path / "forward")
        backward = build_with(list(reversed(values)), tmp_path / "backward")
        assert forward == backward

    def test_manifest_timestamps_do_not_leak_into_parts(self, tmp_path: Path):
        settings = _settings(tmp_path, waf_source=write_rule_pack(tmp_path / "w.json"))
        cache = IntelCache(settings.resolved_cache_db)
        builder = Builder(settings, cache)
        first = builder.build(version=1, output_root=tmp_path / "a")
        second = builder.build(version=1, output_root=tmp_path / "b")
        for key in first.manifest.parts:
            payload = _part_bytes(first, key)
            for stamp in (
                first.manifest.created_at.strftime("%Y-%m-%dT%H:%M:%SZ").encode(),
                second.manifest.created_at.strftime("%Y-%m-%dT%H:%M:%SZ").encode(),
            ):
                assert stamp not in payload, f"{key} embeds the build timestamp"
        cache.close()
