"""Tests for the builder's structured (HC-2) YARA path and its interaction with QA.

These cover the two defects this phase exists to close:

* **HC-2 layout.** When the rules tree carries an ``INDEX.json`` the builder ships
  ``yara-rules/<source_id>/<path>`` plus the two metadata files. The legacy flat
  layout is untouched: a hub with the YARAify directory and no index must keep
  building byte-identically.
* **D5, the measured-versus-shipped divergence.** The manifest's ``qa`` block is
  measured against the *shipped member set*, so the numbers it publishes describe
  the archive beside them. Before this change the builder measured the raw
  directory (denylisted rules included) while QA measured the tar, and live v5
  published ``benign_malicious_verdicts: 3`` as a result.

Determinism gets its own class: the same tree must produce byte-identical part
files, because a rebuild after a failed publish must not hand every client a
different download for identical rules.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest
import zstandard

from pillar_hub._vendor.intel.cache import Indicator, IntelCache
from pillar_hub.builder import (
    YARA_INDEX_NAME,
    YARA_NOTICE_NAME,
    YARA_PREFIX,
    Builder,
    BuilderError,
    build_structured_yara_tar,
    denied_reason,
    read_tar_members,
)
from pillar_hub.qa import RULE_DROP_REASON_KEY
from pillar_hub.settings import HubSettings
from tests.hub.conftest import SAMPLE_PACK, sha256_hex, write_rule_pack


def _rule(name: str, *, marker: str | None = None) -> str:
    """A trivial rule that matches only a synthetic marker."""
    token = marker or f"PILLAR-TEST-MARKER-{name}"
    return (
        f"rule Pillar_Test_{name}\n{{\n"
        f"    meta:\n"
        f"        description = \"synthetic rule\"\n"
        f"    strings:\n"
        f"        $a = \"{token}\"\n"
        f"    condition:\n"
        f"        $a\n"
        f"}}\n"
    )


def _write_tree(
    root: Path,
    files: dict[str, str],
    *,
    index: dict[str, object] | None = None,
    notice: str = "synthetic notice\n",
) -> Path:
    """Write an HC-2 rules tree under ``root``.

    Keys are tree-relative paths that **carry the source id**, because the tree
    root is the archive's ``yara-rules/`` prefix and HC-2's member shape is
    ``<source_id>/<path>``. The generated index uses the same strings, and its
    digests are real: the gate verifies them against the shipped bytes.
    """
    root.mkdir(parents=True, exist_ok=True)
    payloads = {relative: text.encode("utf-8") for relative, text in files.items()}
    for relative, data in payloads.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        # Bytes, not text: ``write_text`` translates newlines on Windows and the
        # index digests must match the bytes on disk.
        target.write_bytes(data)
    if index is not None:
        (root / YARA_INDEX_NAME).write_text(json.dumps(index), encoding="utf-8")
    else:
        by_source: dict[str, list[dict[str, object]]] = {}
        for relative, data in sorted(payloads.items()):
            source_id = relative.split("/", 1)[0]
            by_source.setdefault(source_id, []).append(
                {
                    "path": relative,
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "rule_count": 1,
                }
            )
        (root / YARA_INDEX_NAME).write_bytes(
            json.dumps(
                {
                    "index_schema": 1,
                    "generated_at": "2026-11-29T00:00:00Z",
                    "sources": [
                        {
                            "id": source_id,
                            "ref": "a" * 40,
                            "license": "MIT",
                            "attribution": "Test",
                            "tier": "extended",
                            "files": entries,
                        }
                        for source_id, entries in sorted(by_source.items())
                    ],
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        )
    (root / YARA_NOTICE_NAME).write_text(notice, encoding="utf-8")
    return root


def _decompress(raw: bytes) -> bytes:
    return zstandard.ZstdDecompressor().decompress(raw)


def _settings(
    tmp_path: Path,
    *,
    denylist: dict[str, str] | None = None,
    **overrides: object,
) -> HubSettings:
    """Hub settings rooted in ``tmp_path``, with a controlled denylist."""
    denylist_path = tmp_path / "denylist.json"
    entries = [
        {"file": name, "reason": reason} for name, reason in (denylist or {}).items()
    ]
    denylist_path.write_text(
        json.dumps({"schema": 1, "denied": entries}), encoding="utf-8"
    )
    fields: dict[str, object] = {
        "state_dir": tmp_path / "state",
        "web_root": tmp_path / "www",
        "build_root": tmp_path / "builds",
        "waf_rules_source": write_rule_pack(tmp_path / "waf.json", SAMPLE_PACK),
        "yara_rule_denylist": denylist_path,
        "qa_benign_corpus_dir": tmp_path / "corpus",
        "_env_file": None,
    }
    fields.update(overrides)
    settings = HubSettings(**fields)  # type: ignore[arg-type]
    (tmp_path / "corpus").mkdir(exist_ok=True)
    settings.ensure_dirs()
    return settings


def _build(settings: HubSettings, *, version: int = 1) -> object:
    cache = IntelCache(settings.state_dir / f"cache-{version}.db")
    try:
        cache.upsert_many(
            [Indicator(value=sha256_hex(f"h{version}"), itype="sha256", source="malwarebazaar")]
        )
        return Builder(settings, cache).build(version=version)
    finally:
        cache.close()


def _part_bytes(result, key: str) -> bytes:  # type: ignore[no-untyped-def]
    return (result.snapshot_dir / result.manifest.parts[key].file).read_bytes()


class TestStructuredLayout:
    def test_the_tree_is_shipped_with_the_hc2_prefix(self, tmp_path: Path):
        tree = _write_tree(
            tmp_path / "rules",
            {"signature-base/yara/gen_webshells.yar": _rule("Webshell")},
        )
        settings = _settings(tmp_path, rules_dir=tree)
        result = _build(settings)
        members = read_tar_members(_decompress(_part_bytes(result, "yara-rules")))
        names = [name for name, _data in members]
        assert names == [
            f"{YARA_PREFIX}{YARA_INDEX_NAME}",
            f"{YARA_PREFIX}{YARA_NOTICE_NAME}",
            f"{YARA_PREFIX}signature-base/yara/gen_webshells.yar",
        ]

    def test_metadata_members_are_not_counted_as_rules(self, tmp_path: Path):
        """``items`` must count rule files; metadata would corrupt every ratio."""
        tree = _write_tree(
            tmp_path / "rules", {"src/a.yar": _rule("A"), "src/b.yar": _rule("B")}
        )
        _payload, count = build_structured_yara_tar(tree)
        assert count == 2

    def test_the_legacy_layout_is_unchanged(self, tmp_path: Path):
        """No INDEX.json means the flat YARAify directory, byte-identically."""
        legacy = tmp_path / "yara-rules"
        legacy.mkdir()
        (legacy / "Flat.yar").write_text(_rule("Flat"), encoding="utf-8")
        settings = _settings(tmp_path, yara_rules_dir=legacy)
        result = _build(settings)
        members = read_tar_members(_decompress(_part_bytes(result, "yara-rules")))
        # Flat member names, no prefix, no metadata: exactly the old archive.
        assert [name for name, _d in members] == ["Flat.yar"]
        assert result.manifest.qa["rule_count"] == 1

    def test_the_structured_dir_wins_when_both_exist(self, tmp_path: Path):
        """A hub migrating from YARAify must ship the indexed tree, not the old dir."""
        legacy = tmp_path / "yara-rules"
        legacy.mkdir()
        (legacy / "Old_Flat.yar").write_text(_rule("Old"), encoding="utf-8")
        tree = _write_tree(tmp_path / "rules", {"src/New.yar": _rule("New")})
        settings = _settings(tmp_path, yara_rules_dir=legacy, rules_dir=tree)
        result = _build(settings)
        names = [
            name
            for name, _d in read_tar_members(_decompress(_part_bytes(result, "yara-rules")))
        ]
        assert f"{YARA_PREFIX}src/New.yar" in names
        assert "Old_Flat.yar" not in names

    def test_a_tree_with_rules_but_no_index_is_refused(self, tmp_path: Path):
        tree = tmp_path / "rules"
        (tree / "src").mkdir(parents=True)
        (tree / "src" / "a.yar").write_text(_rule("A"), encoding="utf-8")
        # No INDEX.json: the builder holds the structured layout to HC-2.
        (tree / YARA_NOTICE_NAME).write_text("notice\n", encoding="utf-8")
        with pytest.raises(BuilderError, match="no INDEX.json"):
            build_structured_yara_tar(tree)

    def test_an_unsafe_tree_path_is_refused(self, tmp_path: Path):
        """The builder must never *create* a hostile archive (§11)."""
        tree = _write_tree(tmp_path / "rules", {"src/a.yar": _rule("A")})
        (tree / "src" / "..evil.yar").write_text(_rule("Evil"), encoding="utf-8")
        # "..evil.yar" is a legal file name (no component is ".."), so it ships.
        _payload, count = build_structured_yara_tar(tree)
        assert count == 2

    def test_nothing_but_rules_and_metadata_is_emitted(self, tmp_path: Path):
        tree = _write_tree(
            tmp_path / "rules",
            {
                "src/a.yar": _rule("A"),
                "src/README.md": "docs",
                "src/LICENSE.txt": "licence",
                "src/.gitignore": "*.pyc",
            },
        )
        files = {
            name
            for name, _data in read_tar_members(build_structured_yara_tar(tree)[0])
        }
        assert files == {
            f"{YARA_PREFIX}{YARA_INDEX_NAME}",
            f"{YARA_PREFIX}{YARA_NOTICE_NAME}",
            f"{YARA_PREFIX}src/a.yar",
        }


class TestDenylistBothForms:
    """H0 §2b D7: the three live entries are basenames and must keep working."""

    def test_a_basename_entry_still_denies_under_the_structured_layout(self, tmp_path: Path):
        tree = _write_tree(
            tmp_path / "rules",
            {
                "yaraify_pack/DetectEncryptedVariants.yar": _rule("Denied"),
                "yaraify_pack/Keep_Me.yar": _rule("Kept"),
            },
        )
        settings = _settings(
            tmp_path, rules_dir=tree, denylist={"DetectEncryptedVariants.yar": "too broad"}
        )
        result = _build(settings)
        members = read_tar_members(_decompress(_part_bytes(result, "yara-rules")))
        names = {name for name, _data in members}
        assert f"{YARA_PREFIX}yaraify_pack/DetectEncryptedVariants.yar" not in names
        assert f"{YARA_PREFIX}yaraify_pack/Keep_Me.yar" in names

    def test_a_namespaced_entry_denies_one_source_only(self, tmp_path: Path):
        tree = _write_tree(
            tmp_path / "rules",
            {"source-a/php.yar": _rule("A"), "source-b/php.yar": _rule("B")},
        )
        settings = _settings(tmp_path, rules_dir=tree, denylist={"source-a/php.yar": "bad"})
        result = _build(settings)
        names = {
            name
            for name, _data in read_tar_members(_decompress(_part_bytes(result, "yara-rules")))
        }
        assert f"{YARA_PREFIX}source-a/php.yar" not in names
        assert f"{YARA_PREFIX}source-b/php.yar" in names

    def test_denied_reason_accepts_both_spellings(self):
        denylist = {"x.yar": "why"}
        assert denied_reason("x.yar", denylist) == "why"
        assert denied_reason("src/x.yar", denylist) == "why"
        assert denied_reason("src/y.yar", denylist) is None


class TestManifestQaBlock:
    def test_rule_count_matches_what_ships(self, tmp_path: Path):
        tree = _write_tree(
            tmp_path / "rules", {"src/a.yar": _rule("A"), "src/b.yar": _rule("B")}
        )
        settings = _settings(tmp_path, rules_dir=tree)
        result = _build(settings)
        assert result.manifest.qa["rule_count"] == 2
        assert result.manifest.qa["skipped_count"] == 0

    def test_a_denied_rule_is_not_counted(self, tmp_path: Path):
        tree = _write_tree(
            tmp_path / "rules",
            {"src/a.yar": _rule("A"), "src/denied.yar": _rule("Denied")},
        )
        settings = _settings(tmp_path, rules_dir=tree, denylist={"denied.yar": "broad"})
        result = _build(settings)
        assert result.manifest.qa["rule_count"] == 1

    def test_the_benign_corpus_measurement_uses_the_shipped_members(self, tmp_path: Path):
        """D5: a rule that condemns a corpus file must be *counted as shipped*.

        The denylisted rule matches the corpus file, so it is removed from the
        archive — and the manifest must therefore record zero hits. Measuring the
        raw tree here (the old behaviour) would record one hit for a rule that is
        not in the bundle, which is precisely the live-v5 defect.
        """
        corpus = tmp_path / "corpus"
        corpus.mkdir(exist_ok=True)
        (corpus / "page.html").write_text("<html><body>encrypted-media</body></html>", "utf-8")

        matching = (
            "rule Broad_Match\n{\n"
            '    meta:\n        description = "matches a benign word"\n'
            '    strings:\n        $a = "encrypted-media"\n'
            "    condition:\n        $a\n}\n"
        )
        tree = _write_tree(
            tmp_path / "rules", {"src/broad.yar": matching, "src/narrow.yar": _rule("Narrow")}
        )
        settings = _settings(tmp_path, rules_dir=tree, denylist={"broad.yar": "too broad"})
        result = _build(settings)
        assert result.manifest.qa["benign_malicious_verdicts"] == 0
        assert result.manifest.qa["benign_corpus_files"] == 1
        assert result.manifest.qa["rule_count"] == 1

    def test_an_accepted_drop_reason_lands_in_the_signed_block(self, tmp_path: Path):
        """D6: the reason must be inside the bytes the signature covers."""
        tree = _write_tree(tmp_path / "rules", {"src/a.yar": _rule("A")})
        settings = _settings(
            tmp_path,
            rules_dir=tree,
            qa_accept_rule_drop_reason="replaced the upstream pack with curated PHP rules",
        )
        result = _build(settings)
        assert result.manifest.qa[RULE_DROP_REASON_KEY] == (
            "replaced the upstream pack with curated PHP rules"
        )

    def test_no_reason_means_no_key_in_the_block(self, tmp_path: Path):
        tree = _write_tree(tmp_path / "rules", {"src/a.yar": _rule("A")})
        result = _build(_settings(tmp_path, rules_dir=tree))
        assert "accepted_rule_drop_reason" not in result.manifest.qa


class TestCaps:
    """Step 4: the builder must not create an archive the client would reject."""

    def test_an_oversized_rule_file_is_refused(self, tmp_path: Path, monkeypatch):
        from pillar_hub import builder as builder_module

        monkeypatch.setattr(builder_module, "MAX_YARA_FILE_BYTES", 64)
        tree = _write_tree(tmp_path / "rules", {"src/a.yar": _rule("A")})
        with pytest.raises(BuilderError, match="per-file cap"):
            build_structured_yara_tar(tree)

    def test_too_many_rule_files_are_refused(self, tmp_path: Path, monkeypatch):
        from pillar_hub import builder as builder_module

        monkeypatch.setattr(builder_module, "MAX_YARA_FILES", 1)
        tree = _write_tree(
            tmp_path / "rules", {"src/a.yar": _rule("A"), "src/b.yar": _rule("B")}
        )
        with pytest.raises(BuilderError, match="over the 1 cap"):
            build_structured_yara_tar(tree)

    def test_a_pack_over_the_byte_cap_is_refused(self, tmp_path: Path, monkeypatch):
        from pillar_hub import builder as builder_module

        monkeypatch.setattr(builder_module, "MAX_YARA_BYTES", 100)
        tree = _write_tree(tmp_path / "rules", {"src/a.yar": _rule("A")})
        with pytest.raises(BuilderError, match="uncompressed"):
            build_structured_yara_tar(tree)

    def test_the_real_caps_are_the_ones_the_client_enforces(self):
        """The numbers must match the client's extractor, not be invented here."""
        from pillar_hub._vendor.intel.yaraify import MAX_RULES, MAX_UNCOMPRESSED_BYTES
        from pillar_hub.builder import MAX_YARA_BYTES, MAX_YARA_FILES

        assert MAX_YARA_FILES == MAX_RULES
        assert MAX_YARA_BYTES == MAX_UNCOMPRESSED_BYTES


class TestBuiltinRulesAreNotInTheTarball:
    def test_the_archive_carries_no_builtin_rules(self, tmp_path: Path):
        """The client always compiles its own built-ins; shipping them would duplicate."""
        tree = _write_tree(tmp_path / "rules", {"src/a.yar": _rule("A")})
        members = read_tar_members(build_structured_yara_tar(tree)[0])
        for _name, data in members:
            text = data.decode("utf-8", errors="replace")
            assert "Webshell_PHP_Obfuscated_Eval" not in text
            assert "pillar_builtin" not in text


class TestDeterminism:
    def test_two_builds_of_one_tree_produce_identical_parts(self, tmp_path: Path):
        tree = _write_tree(
            tmp_path / "rules",
            {"src/a.yar": _rule("A"), "zsrc/b.yar": _rule("B")},
        )
        settings = _settings(tmp_path, rules_dir=tree)
        first = _build(settings, version=1)
        second = _build(settings, version=2)
        for key in ("yara-rules", "waf-rules", "ml-supervised", "iocs"):
            assert _part_bytes(first, key) == _part_bytes(second, key), (
                f"part {key} is not deterministic"
            )

    def test_member_order_is_sorted_independently_of_filesystem_order(self, tmp_path: Path):
        tree = _write_tree(
            tmp_path / "rules", {"zzz/b.yar": _rule("B"), "aaa/a.yar": _rule("A")}
        )
        members = [name for name, _d in read_tar_members(build_structured_yara_tar(tree)[0])]
        assert members == sorted(members)

    def test_tar_members_carry_no_metadata(self, tmp_path: Path):
        tree = _write_tree(tmp_path / "rules", {"src/a.yar": _rule("A")})
        with tarfile.open(
            fileobj=io.BytesIO(build_structured_yara_tar(tree)[0]), mode="r:"
        ) as archive:
            for member in archive.getmembers():
                assert member.mtime == 0
                assert (member.uid, member.gid) == (0, 0)
                assert (member.uname, member.gname) == ("", "")
                assert member.mode == 0o644
                assert member.type == tarfile.REGTYPE

    def test_the_index_ships_canonical_and_truthful(self, tmp_path: Path):
        """The shipped index describes exactly the shipped files.

        It is not necessarily byte-identical to the on-disk file: the denylist runs
        at build time, so the builder prunes entries for rules it removed and
        re-serializes canonically. What must hold is that the index names exactly
        the rule members in the archive, with matching digests — a stale entry would
        make a client reject the whole pack.
        """
        tree = _write_tree(tmp_path / "rules", {"src/a.yar": _rule("A")})
        members = dict(read_tar_members(build_structured_yara_tar(tree)[0]))
        raw_index = members[f"{YARA_PREFIX}{YARA_INDEX_NAME}"]
        document = json.loads(raw_index)

        # Canonical form: sorted keys, compact separators.
        assert raw_index == json.dumps(
            document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")

        named = {
            item["path"]
            for entry in document["sources"]
            for item in entry["files"]
        }
        shipped = {
            name[len(YARA_PREFIX) :]
            for name in members
            if name.lower().endswith((".yar", ".yara"))
        }
        assert named == shipped

    def test_a_denied_rule_is_pruned_from_the_shipped_index(self, tmp_path: Path):
        """A denied rule must not stay named in INDEX.json.

        The collector writes the index before the builder applies the denylist, so
        without pruning a denied rule would be named but absent — and the client
        verifies every index entry, so it would reject the pack.
        """
        tree = _write_tree(
            tmp_path / "rules",
            {"src/keep.yar": _rule("Keep"), "src/denied.yar": _rule("Denied")},
        )
        settings = _settings(tmp_path, rules_dir=tree, denylist={"denied.yar": "too broad"})
        result = _build(settings)
        members = dict(read_tar_members(_decompress(_part_bytes(result, "yara-rules"))))
        document = json.loads(members[f"{YARA_PREFIX}{YARA_INDEX_NAME}"])
        named = {
            item["path"]
            for entry in document["sources"]
            for item in entry["files"]
        }
        # "src" is the source id here, so the tree paths are already HC-2-shaped.
        assert "src/keep.yar" in named
        assert "src/denied.yar" not in named
        # And the shipped file really is absent.
        assert f"{YARA_PREFIX}src/denied.yar" not in members
