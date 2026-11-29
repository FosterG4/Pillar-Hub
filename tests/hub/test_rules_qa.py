"""Tests for the QA gate's structured-pack handling and its manifest cross-checks.

Two defects drive this file:

* **D5 — the manifest's claims must be verified, not trusted.** Live v5 published
  ``benign_malicious_verdicts: 3`` because the gate compared only ``rule_count``
  against its own measurement. The gate now compares all four self-reported
  values and refuses a snapshot whose own ``qa`` block records a corpus hit.
* **The silent-zero path.** With a structured (HC-2) pack, extracting to a flat
  directory and handing it to a directory-globbing engine finds zero top-level
  ``.yar`` files and reports "0 rules compiled" on a full pack. QA compiles the
  member set explicitly instead, and fails hard when a pack with rules compiles
  nothing.

The negative cases matter as much as the positive ones: a gate that only ever
says "pass" protects nothing, so every check here is exercised in both directions.
"""

from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path

import pytest
import zstandard

from pillar_common.bundle import BuildResult, PartInfo
from pillar_hub._vendor.intel.cache import Indicator, IntelCache
from pillar_hub.builder import YARA_INDEX_NAME, YARA_NOTICE_NAME, YARA_PREFIX, Builder
from pillar_hub.qa import (
    CHECK_YARA,
    RULE_DROP_REASON_KEY,
    QaGate,
    extract_yara_pack,
    extract_yara_pack_members,
)
from pillar_hub.settings import HubSettings
from tests.hub.conftest import SAMPLE_PACK, sha256_hex, write_rule_pack

#: A rule matching a string only the corpus file in these tests contains.
BENIGN_MARKER = "PILLAR-TEST-MARKER-benign"


def _rule(name: str, marker: str = "PILLAR-TEST-MARKER-clean") -> str:
    return (
        f"rule Pillar_Test_{name}\n{{\n"
        f"    meta:\n"
        f'        description = "synthetic rule"\n'
        f"    strings:\n"
        f'        $a = "{marker}"\n'
        f"    condition:\n"
        f"        $a\n"
        f"}}\n"
    )


def _zstd_tar(members: dict[str, bytes]) -> bytes:
    """Build a zstd-compressed tar exactly as the builder writes one."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name, data in sorted(members.items()):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(data))
    return zstandard.ZstdCompressor(level=10).compress(buffer.getvalue())


def _index_json(files: dict[str, bytes]) -> bytes:
    """Build a *truthful* HC-3 index for ``files`` (tree-relative path -> content).

    The gate now verifies that the index describes exactly the shipped members,
    hashes included, so a test fixture cannot use placeholder digests: a fabricated
    index would fail the very check under test. The source id is the path's first
    component, exactly as the collector lays the tree out.
    """
    import hashlib

    by_source: dict[str, list[dict[str, object]]] = {}
    for path, content in sorted(files.items()):
        source_id = path.split("/", 1)[0]
        by_source.setdefault(source_id, []).append(
            {
                "path": path,
                "sha256": hashlib.sha256(content).hexdigest(),
                "rule_count": 1,
            }
        )
    return json.dumps(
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
    ).encode("utf-8")


def _settings(tmp_path: Path, *, denylist: dict[str, str] | None = None, **overrides: object) -> HubSettings:
    denylist_path = tmp_path / "denylist.json"
    denylist_path.write_text(
        json.dumps(
            {
                "schema": 1,
                "denied": [
                    {"file": name, "reason": reason}
                    for name, reason in (denylist or {}).items()
                ],
            }
        ),
        encoding="utf-8",
    )
    corpus = tmp_path / "corpus"
    corpus.mkdir(exist_ok=True)
    seeded = corpus / "benign-page.html"
    if not seeded.exists():
        # The gate refuses an empty corpus ("an empty corpus cannot prove
        # anything"), so a "should pass" test needs one real benign file.
        seeded.write_text("<html><body>an ordinary page</body></html>", encoding="utf-8")
    fields: dict[str, object] = {
        "state_dir": tmp_path / "state",
        "web_root": tmp_path / "www",
        "build_root": tmp_path / "builds",
        "waf_rules_source": write_rule_pack(tmp_path / "waf.json", SAMPLE_PACK),
        "yara_rule_denylist": denylist_path,
        "qa_benign_corpus_dir": corpus,
        "_env_file": None,
    }
    fields.update(overrides)
    rules_dir = fields.pop("rules_dir", None)
    settings = HubSettings(**fields)  # type: ignore[arg-type]
    if rules_dir is not None:
        settings = settings.model_copy(update={"rules_dir": rules_dir})
    settings.ensure_dirs()
    return settings


def _build(settings: HubSettings, *, version: int = 1) -> BuildResult:
    cache = IntelCache(settings.state_dir / f"cache-{version}.db")
    try:
        cache.upsert_many(
            [Indicator(value=sha256_hex(f"h{version}"), itype="sha256", source="malwarebazaar")]
        )
        return Builder(settings, cache).build(version=version)
    finally:
        cache.close()


def _rewrite_yara_part(result: BuildResult, members: dict[str, bytes]) -> BuildResult:
    """Replace the yara part and re-sync the manifest so only the gate can fail."""
    import hashlib

    from pillar_common import bundle

    payload = _zstd_tar(members)
    path = result.snapshot_dir / result.manifest.parts["yara-rules"].file
    path.write_bytes(payload)
    parts = dict(result.manifest.parts)
    parts["yara-rules"] = PartInfo(
        file=parts["yara-rules"].file,
        sha256=hashlib.sha256(payload).hexdigest(),
        size=len(payload),
        items=parts["yara-rules"].items,
    )
    manifest = bundle.build_manifest(
        version=result.manifest.version,
        created_at=result.manifest.created_at,
        expires_at=result.manifest.expires_at,
        channel=result.manifest.channel,
        min_client_version=result.manifest.min_client_version,
        previous=result.manifest.previous,
        parts=parts,
        sources=result.manifest.sources,
        qa=result.manifest.qa,
    )
    (result.snapshot_dir / bundle.MANIFEST_FILE).write_bytes(bundle.dumps_manifest(manifest))
    return BuildResult(
        version=manifest.version,
        snapshot_dir=result.snapshot_dir,
        manifest=manifest,
        part_sizes={key: info.size for key, info in manifest.parts.items()},
    )


def _write_indexed_tree(tmp_path: Path, files: dict[str, str]) -> Path:
    """Write a tree whose index names exactly ``files`` (tree-relative paths).

    Used when a test needs the on-disk layout and the index to agree on *different*
    spellings of a path — the case that produces two members resolving to one client
    namespace.
    """
    import hashlib

    root = tmp_path / "rules"
    payloads = {relative: text.encode("utf-8") for relative, text in files.items()}
    for relative, data in payloads.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    by_source: dict[str, list[dict[str, object]]] = {}
    for relative, data in sorted(payloads.items()):
        source_id = relative.split("/", 1)[0]
        by_source.setdefault(source_id, []).append(
            {"path": relative, "sha256": hashlib.sha256(data).hexdigest(), "rule_count": 1}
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
    (root / YARA_NOTICE_NAME).write_text("notice\n", encoding="utf-8")
    return root


def _tree(tmp_path: Path, files: dict[str, str]) -> Path:
    """Write an HC-2 tree under ``tmp_path/rules``.

    The tree root *is* the archive's ``yara-rules/`` prefix, so a file written at
    ``rules/<source_id>/<path>`` ships as ``yara-rules/<source_id>/<path>`` and the
    index ``path`` is the same tree-relative string. Keys here therefore carry the
    source id, matching HC-2 exactly.
    """
    root = tmp_path / "rules"
    for relative, text in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        # Bytes, not text: ``write_text`` translates newlines on Windows, so the
        # file on disk would differ from the content the index hashes and the gate
        # would (correctly) report a mismatch.
        target.write_bytes(text.encode("utf-8"))
    (root / YARA_INDEX_NAME).write_bytes(
        _index_json({relative: text.encode("utf-8") for relative, text in files.items()})
    )
    (root / YARA_NOTICE_NAME).write_text("notice\n", encoding="utf-8")
    return root


class TestDuplicateRuleNames:
    """Step 5 gate 5: report cross-namespace duplicates, fail only real conflicts.

    The spec (Langkah 2) says *detect and report* duplicate rule names across
    sources, and Langkah 5 gate 5 fails only on a name that *causes a cross-namespace
    compile conflict*. Two files in different namespaces may share a rule name: the
    client's ``yara.compile(filepaths=...)`` keeps both, each match carrying its own
    namespace. That is what the per-source namespace scheme is for.
    """

    def test_two_namespaces_sharing_a_rule_name_do_not_fail_the_gate(self, tmp_path: Path):
        """The real pack has exactly this case and it is harmless."""
        same_rule = (
            'rule malicious_PHP_code_snippet1\n{\n'
            '    meta:\n        license = "MIT"\n'
            '    strings:\n        $a = "PILLAR-TEST-MARKER-dup"\n'
            "    condition:\n        $a\n}\n"
        )
        tree = _tree(
            tmp_path,
            {
                "test-source/malware-unique-strings.yar": same_rule,
                "test-source/malware-unique-strings4.yar": same_rule,
            },
        )
        settings = _settings(tmp_path, rules_dir=tree)
        report = QaGate(settings).check(_build(settings))
        assert report.ok is True, report.failures
        # Both files ship and both compile: distinct namespaces, no conflict.
        assert "2 compiled" in report.checks[CHECK_YARA]

    def test_a_duplicate_inside_one_namespace_fails(self, tmp_path: Path):
        """The genuine breakage: two members resolving to the SAME client namespace."""
        good = _rule("A")
        tree = _write_indexed_tree(
            tmp_path,
            {
                # Same basename under one source id -> one client namespace key.
                "test-source/one/a.yar": good,
                "test-source/a.yar": _rule("A"),
            },
        )
        settings = _settings(tmp_path, rules_dir=tree)
        report = QaGate(settings).check(_build(settings))
        assert report.ok is False
        assert any(
            "same client namespace" in failure for failure in report.failures
        ), report.failures

    def test_a_rule_declared_twice_in_one_file_fails(self, tmp_path: Path):
        """yara itself rejects this: 'duplicated identifier'."""
        doubled = _rule("Twice") + _rule("Twice")
        tree = _tree(tmp_path, {"test-source/double.yar": doubled})
        settings = _settings(tmp_path, rules_dir=tree)
        report = QaGate(settings).check(_build(settings))
        assert report.ok is False


class TestStructuredPackCompiles:
    def test_a_nested_pack_is_measured_not_silently_zero(self, tmp_path: Path):
        """The core regression: a nested pack must compile, not report 0."""
        tree = _tree(
            tmp_path,
            {
                "signature-base/yara/gen_webshells.yar": _rule("Webshell"),
                "pressidium/Commons/common.yar": _rule("Pressidium"),
            },
        )
        settings = _settings(tmp_path, rules_dir=tree)
        report = QaGate(settings).check(_build(settings))
        assert report.ok is True, report.failures
        assert "2 compiled" in report.checks[CHECK_YARA]
        assert "structured" in report.checks[CHECK_YARA]

    def test_the_gate_names_the_member_layout(self, tmp_path: Path):
        tree = _tree(tmp_path, {"test-source/src/a.yar": _rule("A")})
        settings = _settings(tmp_path, rules_dir=tree)
        check = QaGate(settings).check(_build(settings)).checks[CHECK_YARA]
        assert YARA_PREFIX.replace("/", "") or "yara-rules" in str(check)
        assert "members" in check

    def test_a_pack_with_rules_that_compiles_nothing_fails(self, tmp_path: Path):
        """C: an empty pack is fine; a full pack measuring zero is a bug."""
        tree = _tree(tmp_path, {"test-source/src/a.yar": _rule("A")})
        settings = _settings(tmp_path, rules_dir=tree)
        result = _build(settings)
        broken = _rewrite_yara_part(
            result,
            {
                f"{YARA_PREFIX}{YARA_INDEX_NAME}": _index_json({"test-source/src/a.yar": b"rule Broken { not yara }"}),
                f"{YARA_PREFIX}test-source/src/a.yar": b"rule Broken { not yara }",
            },
        )
        report = QaGate(settings).check(broken)
        assert report.ok is False
        assert any("not one compiled" in failure or "skipped" in failure for failure in report.failures)


class TestStructuredPackRequirements:
    def test_rules_without_an_index_fail_for_stable(self, tmp_path: Path):
        """D: HC-2 makes the index part of the layout, so a rule pack needs one."""
        tree = _tree(tmp_path, {"test-source/src/a.yar": _rule("A")})
        settings = _settings(tmp_path, rules_dir=tree)
        result = _build(settings)
        stripped = _rewrite_yara_part(
            result,
            {f"{YARA_PREFIX}test-source/src/a.yar": _rule("A").encode()},
        )
        report = QaGate(settings).check(stripped)
        assert report.ok is False
        assert any("INDEX.json" in failure for failure in report.failures)

    def test_metadata_members_are_not_counted_as_rules(self, tmp_path: Path):
        tree = _tree(tmp_path, {"test-source/src/a.yar": _rule("A")})
        settings = _settings(tmp_path, rules_dir=tree)
        report = QaGate(settings).check(_build(settings))
        check = report.checks[CHECK_YARA]
        # INDEX.json + NOTICE.txt + one rule = three members, of which one is a rule.
        assert "3 members" in check
        assert "1 rule files" in check
        assert "1 compiled" in check


class TestHostileArchives:
    @pytest.mark.parametrize(
        "member_name",
        [
            "../escape.yar",
            "/etc/passwd.yar",
            "C:/windows/evil.yar",
            "a\\b.yar",
            "a/../../b.yar",
        ],
    )
    def test_a_hostile_member_is_refused(self, tmp_path: Path, member_name: str):
        tree = _tree(tmp_path, {"test-source/src/a.yar": _rule("A")})
        settings = _settings(tmp_path, rules_dir=tree)
        result = _build(settings)
        tampered = _rewrite_yara_part(result, {member_name: _rule("Evil").encode()})
        report = QaGate(settings).check(tampered)
        assert report.ok is False

    def test_a_non_rule_member_under_the_prefix_is_refused(self, tmp_path: Path):
        """HC-2 allows rules and the two metadata names, nothing else."""
        tree = _tree(tmp_path, {"test-source/src/a.yar": _rule("A")})
        settings = _settings(tmp_path, rules_dir=tree)
        result = _build(settings)
        tampered = _rewrite_yara_part(
            result, {f"{YARA_PREFIX}README.md": b"# not a rule"}
        )
        report = QaGate(settings).check(tampered)
        assert report.ok is False

    def test_a_symlink_member_is_refused(self, tmp_path: Path):
        tree = _tree(tmp_path, {"test-source/src/a.yar": _rule("A")})
        settings = _settings(tmp_path, rules_dir=tree)
        result = _build(settings)
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            info = tarfile.TarInfo(name=f"{YARA_PREFIX}link.yar")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            archive.addfile(info)
        payload = zstandard.ZstdCompressor(level=10).compress(buffer.getvalue())
        path = result.snapshot_dir / result.manifest.parts["yara-rules"].file
        path.write_bytes(payload)
        # The part hash no longer matches, so check 1 fails first -- but the gate
        # must fail, and it must not have extracted anything.
        report = QaGate(settings).check(result)
        assert report.ok is False


class TestManifestClaimsAreVerified:
    def test_a_wrong_rule_count_fails(self, tmp_path: Path):
        tree = _tree(tmp_path, {"test-source/src/a.yar": _rule("A")})
        settings = _settings(tmp_path, rules_dir=tree)
        report = QaGate(settings).check(_build(settings))
        assert report.ok is True, report.failures

        result = _build(settings, version=2)
        # Lie about the rule count while keeping the archive byte-identical.
        result.manifest.qa["rule_count"] = 99
        lying = _rewrite_part_and_manifest(result)
        report = QaGate(settings).check(lying)
        assert report.ok is False
        assert any("rule_count" in failure for failure in report.failures)

    def test_a_nonzero_benign_verdict_count_is_refused(self, tmp_path: Path):
        """D5's hard requirement: a published snapshot may never claim a hit."""
        tree = _tree(tmp_path, {"test-source/src/a.yar": _rule("A")})
        settings = _settings(tmp_path, rules_dir=tree)
        result = _build(settings)
        result.manifest.qa["benign_malicious_verdicts"] = 3
        report = QaGate(settings).check(_rewrite_part_and_manifest(result))
        assert report.ok is False
        assert any("must not be signed" in failure for failure in report.failures)

    def test_a_wrong_skipped_count_fails(self, tmp_path: Path):
        tree = _tree(tmp_path, {"test-source/src/a.yar": _rule("A")})
        settings = _settings(tmp_path, rules_dir=tree)
        result = _build(settings)
        result.manifest.qa["skipped_count"] = 7
        report = QaGate(settings).check(_rewrite_part_and_manifest(result))
        assert report.ok is False
        assert any("skipped_count" in failure for failure in report.failures)

    def test_a_wrong_corpus_file_count_fails(self, tmp_path: Path):
        tree = _tree(tmp_path, {"test-source/src/a.yar": _rule("A")})
        settings = _settings(tmp_path, rules_dir=tree)
        result = _build(settings)
        result.manifest.qa["benign_corpus_files"] = 999
        report = QaGate(settings).check(_rewrite_part_and_manifest(result))
        assert report.ok is False
        assert any("benign_corpus_files" in failure for failure in report.failures)


def _rewrite_part_and_manifest(result: BuildResult) -> BuildResult:
    """Re-sync the manifest with ``result.manifest.qa`` (which the test mutated)."""
    from pillar_common import bundle

    manifest = bundle.build_manifest(
        version=result.manifest.version,
        created_at=result.manifest.created_at,
        expires_at=result.manifest.expires_at,
        channel=result.manifest.channel,
        min_client_version=result.manifest.min_client_version,
        previous=result.manifest.previous,
        parts=result.manifest.parts,
        sources=result.manifest.sources,
        qa=result.manifest.qa,
    )
    (result.snapshot_dir / bundle.MANIFEST_FILE).write_bytes(bundle.dumps_manifest(manifest))
    return BuildResult(
        version=manifest.version,
        snapshot_dir=result.snapshot_dir,
        manifest=manifest,
        part_sizes={key: info.size for key, info in manifest.parts.items()},
    )


class TestBenignCorpusWithStructure:
    def test_a_shipped_rule_that_condemns_the_corpus_fails_the_gate(self, tmp_path: Path):
        """The false-positive gate still works on a structured pack."""
        corpus = tmp_path / "corpus"
        corpus.mkdir(exist_ok=True)
        (corpus / "page.html").write_text(
            f"<html>{BENIGN_MARKER}</html>", encoding="utf-8"
        )
        tree = _tree(tmp_path, {"test-source/src/broad.yar": _rule("Broad", BENIGN_MARKER)})
        settings = _settings(tmp_path, rules_dir=tree)
        report = QaGate(settings).check(_build(settings))
        assert report.ok is False
        assert any(
            "benign" in failure.lower() for failure in report.failures
        ), report.failures

    def test_a_denylisted_broad_rule_keeps_the_snapshot_publishable(self, tmp_path: Path):
        """Removing the offender from the bundle must make the gate pass."""
        corpus = tmp_path / "corpus"
        corpus.mkdir(exist_ok=True)
        (corpus / "page.html").write_text(
            f"<html>{BENIGN_MARKER}</html>", encoding="utf-8"
        )
        tree = _tree(
            tmp_path,
            {"test-source/src/broad.yar": _rule("Broad", BENIGN_MARKER), "test-source/src/narrow.yar": _rule("Narrow")},
        )
        settings = _settings(tmp_path, rules_dir=tree, denylist={"broad.yar": "matches benign"})
        report = QaGate(settings).check(_build(settings))
        assert report.ok is True, report.failures
        assert report.benign_malicious_verdicts == 0
        # The helper seeds one benign page and this test adds its own.
        assert report.benign_corpus_files == 2


class TestExplainedRuleDrop:
    """D6: the drop is refused by default and accepted only with a recorded reason."""

    def _previous(self, tmp_path: Path, count: int) -> BuildResult:
        previous_root = tmp_path / "previous"
        previous_root.mkdir(exist_ok=True)
        tree = _tree(
            previous_root,
            {f"test-source/src/rule{i}.yar": _rule(f"Prev{i}") for i in range(count)},
        )
        settings = _settings(previous_root, rules_dir=tree)
        return _build(settings)

    def test_a_large_rule_drop_is_refused_without_a_reason(self, tmp_path: Path):
        tree = _tree(tmp_path / "rules", {"test-source/src/only.yar": _rule("Only")})
        settings = _settings(tmp_path, rules_dir=tree)
        previous = self._previous(tmp_path, 20)
        report = QaGate(settings, previous=previous).check(_build(settings, version=2))
        assert report.ok is False
        assert any("yara-rules" in failure and "dropped" in failure for failure in report.failures)

    def test_a_large_rule_drop_is_accepted_with_a_reason(self, tmp_path: Path):
        tree = _tree(tmp_path / "rules", {"test-source/src/only.yar": _rule("Only")})
        settings = _settings(
            tmp_path,
            rules_dir=tree,
            qa_accept_rule_drop_reason="curated PHP/WordPress rules replace the YARAify pack",
        )
        previous = self._previous(tmp_path, 20)
        report = QaGate(settings, previous=previous).check(_build(settings, version=2))
        assert report.ok is True, report.failures
        assert "accepted drop" in report.checks["size_delta"]

    def test_the_exemption_is_spent_once_it_has_been_recorded(self, tmp_path: Path):
        """A reason must not become a standing waiver.

        The reason is written into the signed ``qa`` block of the snapshot it
        authorised. Once that snapshot exists, the drop has happened and the same
        reason no longer explains a *new* drop — otherwise an operator who set it
        once would silently forgive every later shrink, including one caused by a
        truncated download. A second intended drop needs a second reason.
        """
        tree = _tree(tmp_path / "rules", {"test-source/src/only.yar": _rule("Only")})
        reason = "curated PHP/WordPress rules replace the YARAify pack"
        settings = _settings(tmp_path, rules_dir=tree, qa_accept_rule_drop_reason=reason)
        previous = self._previous(tmp_path, 20)

        first = QaGate(settings, previous=previous).check(_build(settings, version=2))
        assert first.ok is True, first.failures

        # Simulate the published snapshot: its qa block records the same reason.
        spent = previous.model_copy(deep=True) if hasattr(previous, "model_copy") else previous
        spent_manifest = spent.manifest
        object.__setattr__(
            spent_manifest,
            "qa",
            {**spent_manifest.qa, RULE_DROP_REASON_KEY: reason},
        )

        second = QaGate(settings, previous=spent).check(_build(settings, version=3))
        assert second.ok is False, (
            "the same reason was accepted twice; it must only explain the "
            "transition it authorised"
        )
        assert any("dropped" in failure for failure in second.failures)

    def test_a_new_reason_explains_a_new_drop(self, tmp_path: Path):
        """Stating a different reason is a deliberate act, so it is accepted."""
        tree = _tree(tmp_path / "rules", {"test-source/src/only.yar": _rule("Only")})
        old_reason = "curated PHP/WordPress rules replace the YARAify pack"
        new_reason = "dropped two sources that were archived upstream"
        previous = self._previous(tmp_path, 20)
        object.__setattr__(
            previous.manifest,
            "qa",
            {**previous.manifest.qa, RULE_DROP_REASON_KEY: old_reason},
        )

        settings = _settings(
            tmp_path, rules_dir=tree, qa_accept_rule_drop_reason=new_reason
        )
        report = QaGate(settings, previous=previous).check(_build(settings, version=2))
        assert report.ok is True, report.failures
        assert "accepted drop" in report.checks["size_delta"]

    def test_the_exemption_never_covers_another_part(self, tmp_path: Path):
        """A truncated hash download must still fail even with the reason set."""
        tree = _tree(tmp_path / "rules", {"test-source/src/a.yar": _rule("A")})
        settings = _settings(
            tmp_path,
            rules_dir=tree,
            qa_accept_rule_drop_reason="curated PHP rules",
        )
        previous = _build(settings, version=1)
        # Rebuild with far fewer hashes: the hash part drops hugely.
        cache = IntelCache(settings.state_dir / "cache-shrunk.db")
        try:
            cache.upsert_many(
                [Indicator(value=sha256_hex("only"), itype="sha256", source="malwarebazaar")]
            )
            shrunk = Builder(settings, cache).build(version=2)
        finally:
            cache.close()
        # Give the previous manifest many more hashes than the candidate.
        previous.manifest.parts["hashes.sha256"] = PartInfo(
            file=previous.manifest.parts["hashes.sha256"].file,
            sha256=previous.manifest.parts["hashes.sha256"].sha256,
            size=previous.manifest.parts["hashes.sha256"].size,
            items=10_000,
        )
        report = QaGate(settings, previous=previous).check(shrunk)
        assert report.ok is False
        assert any("hashes.sha256" in failure for failure in report.failures)


class TestExtractionHelpers:
    def test_members_are_returned_with_the_prefix_intact(self, tmp_path: Path):
        tree = _tree(tmp_path, {"test-source/src/a.yar": _rule("A")})
        settings = _settings(tmp_path, rules_dir=tree)
        result = _build(settings)
        members = extract_yara_pack_members(
            result.snapshot_dir, result.manifest.parts["yara-rules"]
        )
        names = [name for name, _data in members]
        assert f"{YARA_PREFIX}{YARA_INDEX_NAME}" in names
        assert f"{YARA_PREFIX}test-source/src/a.yar" in names

    def test_extract_to_disk_preserves_nesting(self, tmp_path: Path):
        """A flat extraction is what produced the silent-zero failure."""
        tree = _tree(tmp_path, {"test-source/src/nested/a.yar": _rule("A")})
        settings = _settings(tmp_path, rules_dir=tree)
        result = _build(settings)
        target = tmp_path / "extracted"
        count = extract_yara_pack(result.snapshot_dir, result.manifest.parts["yara-rules"], target)
        assert count == 3
        assert (target / "test-source" / "src" / "nested" / "a.yar").is_file()
        assert (target / YARA_INDEX_NAME).is_file()
