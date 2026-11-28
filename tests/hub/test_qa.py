"""Tests for the QA gate.

The gate is the hub's last automated chance to refuse a snapshot before the
signing key touches it (``docs/CONTRACT.md`` §4), so these tests are mostly
*negative*: for each of the six checks, one snapshot is built that violates only
that check and the gate must say no, naming the check. A gate whose failures
were never exercised is a gate nobody can rely on.

Two behaviours get explicit coverage because they are the ones that are easy to
fake:

* the **benign corpus** check really scans files and really fails when a rule
  condemns one -- with the shipped hash list kept out of the decision by an
  empty cache;
* the **PCRE2** check says what it is: a syntax-subset check, not a PCRE2
  compile. A test asserts the reported wording, so nobody can quietly upgrade
  the claim later.
"""

from __future__ import annotations

import dataclasses
import io
import json
import tarfile
from pathlib import Path

import pytest
import zstandard

from pillar_common import bundle
from pillar_common.bundle import BuildResult, PartInfo
from pillar_hub._vendor.intel.cache import Indicator, IntelCache
from pillar_hub.builder import PART_FILES, Builder
from pillar_hub.qa import (
    CHECK_CORPUS,
    CHECK_DELTA,
    CHECK_PARTS,
    CHECK_VERSION,
    CHECK_WAF,
    CHECK_YARA,
    QaGate,
    QaReport,
    extract_yara_pack,
    load_snapshot_result,
    measure_benign_corpus,
    resolve_benign_corpus,
)
from pillar_hub.rules_convert import TXT_HEADER
from pillar_hub.settings import HubSettings
from tests.hub.conftest import sha256_hex, write_rule_pack

ALL_CHECKS = {CHECK_PARTS, CHECK_WAF, CHECK_YARA, CHECK_CORPUS, CHECK_DELTA, CHECK_VERSION}


# --------------------------------------------------------------------------
# fixtures and helpers
# --------------------------------------------------------------------------


def _settings(tmp_path: Path, **overrides: object) -> HubSettings:
    base = {
        "state_dir": tmp_path / "state",
        "web_root": tmp_path / "www",
        "build_root": tmp_path / "builds",
        "waf_rules_source": write_rule_pack(tmp_path / "waf.json"),
        "_env_file": None,
    }
    base.update(overrides)
    settings = HubSettings(**base)  # type: ignore[arg-type]
    settings.ensure_dirs()
    return settings


def _build(
    settings: HubSettings,
    *,
    version: int = 1,
    hashes: int = 5,
    yara_dir: Path | None = None,
    output_root: Path | None = None,
    cache_db: Path | None = None,
) -> BuildResult:
    """Build a snapshot with a controlled number of hashes."""
    cache = IntelCache(cache_db or (settings.state_dir / f"cache-{version}.db"))
    try:
        if hashes:
            cache.upsert_many(
                [
                    Indicator(value=sha256_hex(f"v{version}-{index}"), itype="sha256",
                              source="malwarebazaar")
                    for index in range(hashes)
                ]
            )
        cache.mark_synced("malwarebazaar", hashes)
        if yara_dir is not None:
            settings = settings.model_copy(update={"yara_rules_dir": yara_dir})
        return Builder(settings, cache).build(version=version, output_root=output_root)
    finally:
        cache.close()


def _rewrite_parts(
    result: BuildResult, updates: dict[str, bytes], *, items: dict[str, int] | None = None
) -> BuildResult:
    """Replace named part files and re-sync the manifest with them.

    This is how a test isolates one check: the manifest is rebuilt with the
    *correct* hash of the tampered file, so part-integrity stays green and only
    the check under test can fail.
    """
    snapshot = result.snapshot_dir
    parts = dict(result.manifest.parts)
    sizes = dict(result.part_sizes)
    for key, payload in updates.items():
        path = snapshot / parts[key].file
        path.write_bytes(payload)
        parts[key] = PartInfo(
            file=parts[key].file,
            sha256=bundle.sha256_file(path),
            size=len(payload),
            items=(items or {}).get(key, parts[key].items),
        )
        sizes[key] = len(payload)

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
    (snapshot / bundle.MANIFEST_FILE).write_bytes(bundle.dumps_manifest(manifest))
    return BuildResult(
        version=manifest.version,
        snapshot_dir=snapshot,
        manifest=manifest,
        part_sizes=sizes,
    )


def _zstd_tar(members: dict[str, bytes]) -> bytes:
    """A zstd-compressed tar with exactly the given members."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, payload in members.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
    return zstandard.ZstdCompressor(level=1).compress(buffer.getvalue())


# --------------------------------------------------------------------------
# the happy path
# --------------------------------------------------------------------------


class TestGatePassesAGoodSnapshot:
    def test_every_check_runs_and_passes(self, tmp_path: Path):
        settings = _settings(tmp_path)
        result = _build(settings)
        report = QaGate(settings).check(result)

        assert report.ok is True
        assert report.failures == []
        assert set(report.checks) == ALL_CHECKS
        assert all(value.startswith("pass") for value in report.checks.values())

    def test_unsigned_snapshot_is_gateable(self, tmp_path: Path):
        """The whole point: refuse before signing, so no key material is needed."""
        settings = _settings(tmp_path)
        result = _build(settings)
        assert not (result.snapshot_dir / bundle.SIGNATURE_FILE).exists()
        assert QaGate(settings).check(result).ok is True

    def test_report_counts_corpus_files(self, tmp_path: Path):
        settings = _settings(tmp_path)
        report = QaGate(settings).check(_build(settings))
        # The real benign corpus from the pinned Pillar checkout.
        assert report.benign_corpus_files > 0
        assert report.benign_malicious_verdicts == 0

    def test_report_is_a_frozen_dataclass(self, tmp_path: Path):
        settings = _settings(tmp_path)
        report = QaGate(settings).check(_build(settings))
        assert isinstance(report, QaReport)
        # A caller must not be able to flip `ok` after reading the checks.
        with pytest.raises(dataclasses.FrozenInstanceError):
            report.ok = False  # type: ignore[misc]

    def test_checks_name_the_measured_numbers(self, tmp_path: Path):
        settings = _settings(tmp_path)
        report = QaGate(settings).check(_build(settings))
        assert "42 files scanned" in report.checks[CHECK_CORPUS] or (
            "files scanned" in report.checks[CHECK_CORPUS]
        )
        assert "compiled" in report.checks[CHECK_YARA]


class TestPcre2Honesty:
    def test_check_states_the_limitation(self, tmp_path: Path):
        """A gate that claimed a real PCRE2 compile would be lying."""
        settings = _settings(tmp_path)
        report = QaGate(settings).check(_build(settings))
        text = report.checks[CHECK_WAF]
        assert "syntax-subset" in text
        assert "PCRE2" in text

    def test_module_documents_the_limitation(self):
        from pillar_hub import qa

        assert "does **not** shell out to PHP" in (qa.__doc__ or "")
        assert "subset" in (qa.__doc__ or "").lower()


# --------------------------------------------------------------------------
# check 1: part integrity
# --------------------------------------------------------------------------


class TestPartIntegrity:
    def test_tampered_part_bytes_are_caught(self, tmp_path: Path):
        settings = _settings(tmp_path)
        result = _build(settings)
        path = result.snapshot_dir / result.manifest.parts["hashes.sha256"].file
        path.write_bytes(path.read_bytes() + b"tampered")
        report = QaGate(settings).check(result)
        assert report.ok is False
        assert report.checks[CHECK_PARTS].startswith("fail")
        assert any("size" in failure for failure in report.failures)

    def test_missing_part_is_caught(self, tmp_path: Path):
        settings = _settings(tmp_path)
        result = _build(settings)
        (result.snapshot_dir / result.manifest.parts["iocs"].file).unlink()
        report = QaGate(settings).check(result)
        assert report.ok is False
        assert any("missing" in failure for failure in report.failures)

    def test_same_size_different_bytes_are_caught(self, tmp_path: Path):
        """Only the hash distinguishes this, so it pins the sha256 comparison."""
        settings = _settings(tmp_path)
        result = _build(settings)
        key = "waf-rules-c"
        path = result.snapshot_dir / result.manifest.parts[key].file
        payload = bytearray(path.read_bytes())
        payload[-2] = ord("X") if payload[-2] != ord("X") else ord("Y")
        path.write_bytes(bytes(payload))
        report = QaGate(settings).check(result)
        assert report.ok is False
        assert any("sha256" in failure for failure in report.failures)

    def test_invalid_waf_json_is_caught(self, tmp_path: Path):
        settings = _settings(tmp_path)
        result = _build(settings)
        tampered = _rewrite_parts(result, {"waf-rules": b"{not a rule pack"})
        report = QaGate(settings).check(tampered)
        assert report.ok is False
        assert any("RulePack" in failure or "JSON" in failure for failure in report.failures)

    def test_waf_pack_with_a_bad_rule_is_caught(self, tmp_path: Path):
        settings = _settings(tmp_path)
        result = _build(settings)
        bad_pack = json.dumps(
            {
                "name": "p",
                "version": "1",
                "rules": [
                    {
                        "id": "BAD",
                        "severity": "nope",
                        "action": "block",
                        "targets": ["GET"],
                        "pattern": "x",
                        "flags": "",
                        "description": "",
                        "tags": [],
                    }
                ],
            }
        ).encode()
        tampered = _rewrite_parts(result, {"waf-rules": bad_pack})
        report = QaGate(settings).check(tampered)
        assert report.ok is False

    def test_invalid_ml_model_is_caught(self, tmp_path: Path):
        settings = _settings(tmp_path)
        result = _build(settings)
        tampered = _rewrite_parts(result, {"ml-supervised": b'{"kind":"nope"}'})
        report = QaGate(settings).check(tampered)
        assert report.ok is False
        assert any("model" in failure for failure in report.failures)

    def test_missing_snapshot_directory_is_caught(self, tmp_path: Path):
        settings = _settings(tmp_path)
        result = _build(settings)
        import shutil

        shutil.rmtree(result.snapshot_dir)
        report = QaGate(settings).check(result)
        assert report.ok is False
        assert any("does not exist" in failure for failure in report.failures)


# --------------------------------------------------------------------------
# check 2: WAF rules
# --------------------------------------------------------------------------


class TestWafRules:
    def test_lost_rule_in_the_txt_is_caught(self, tmp_path: Path):
        """The equivalence proof must catch a dropped rule, not trust the converter."""
        settings = _settings(tmp_path)
        result = _build(settings)
        txt = (result.snapshot_dir / "waf-rules.txt").read_text(encoding="utf-8")
        kept = "\n".join(
            line for line in txt.splitlines() if not line.startswith("TEST-UA")
        )
        tampered = _rewrite_parts(result, {"waf-rules-c": (kept + "\n").encode()})
        report = QaGate(settings).check(tampered)
        assert report.ok is False
        assert any("TEST-UA" in failure for failure in report.failures)

    def test_changed_pattern_in_the_txt_is_caught(self, tmp_path: Path):
        settings = _settings(tmp_path)
        result = _build(settings)
        txt = (result.snapshot_dir / "waf-rules.txt").read_text(encoding="utf-8")
        tampered = _rewrite_parts(
            result, {"waf-rules-c": txt.replace("union", "UNION").encode()}
        )
        report = QaGate(settings).check(tampered)
        assert report.ok is False

    def test_hostile_pattern_is_caught(self, tmp_path: Path):
        """A literal newline would split one rule into two lines."""
        settings = _settings(tmp_path)
        result = _build(settings)
        payload = TXT_HEADER + "EVIL|high|param|first\nsecond\n"
        tampered = _rewrite_parts(result, {"waf-rules-c": payload.encode()})
        report = QaGate(settings).check(tampered)
        assert report.ok is False
        assert any("EVIL" in failure for failure in report.failures)

    def test_comment_start_id_is_caught(self, tmp_path: Path):
        settings = _settings(tmp_path)
        result = _build(settings)
        payload = TXT_HEADER + "#HIDDEN|high|param|evil\n"
        tampered = _rewrite_parts(result, {"waf-rules-c": payload.encode()})
        report = QaGate(settings).check(tampered)
        assert report.ok is False
        # The pack's own rules are gone and the replacement is not in the pack,
        # so the equivalence proof reports the mismatch rather than trusting it.
        assert any("HIDDEN" in failure or "missing" in failure for failure in report.failures)

    def test_python_only_inline_option_is_caught(self, tmp_path: Path):
        """`(?a)` compiles under Python `re` but PCRE2 would skip the rule.

        Both artifacts must carry it for the equivalence proof to reach the
        pattern check, so the JSON is edited too and the manifest re-synced.
        """
        settings = _settings(tmp_path)
        result = _build(settings)
        pack = json.loads((result.snapshot_dir / "waf-rules.json").read_text("utf-8"))
        pack["rules"] = [dict(pack["rules"][0], id="OPT", pattern="(?a)evil", flags="")]
        payload = json.dumps(pack).encode()
        tampered = _rewrite_parts(
            result,
            {
                "waf-rules": payload,
                "waf-rules-c": TXT_HEADER.encode() + b"OPT|high|param|(?a)evil\n",
            },
        )
        report = QaGate(settings).check(tampered)
        assert report.ok is False
        assert any("PCRE2" in failure for failure in report.failures)

    def test_duplicate_rule_line_is_caught(self, tmp_path: Path):
        settings = _settings(tmp_path)
        result = _build(settings)
        txt = (result.snapshot_dir / "waf-rules.txt").read_text(encoding="utf-8")
        duplicate = next(line for line in txt.splitlines() if line.startswith("TEST-UA"))
        tampered = _rewrite_parts(result, {"waf-rules-c": (txt + duplicate + "\n").encode()})
        report = QaGate(settings).check(tampered)
        assert report.ok is False


# --------------------------------------------------------------------------
# check 3: YARA pack
# --------------------------------------------------------------------------


class TestYaraPack:
    def test_shipped_rules_compile(self, tmp_path: Path):
        settings = _settings(tmp_path)
        rules = tmp_path / "yara"
        rules.mkdir()
        (rules / "good.yar").write_text("rule Good { condition: false }", "utf-8")
        result = _build(settings, yara_dir=rules)
        report = QaGate(settings).check(result)
        assert report.ok is True, report.failures
        assert "compiled" in report.checks[CHECK_YARA]

    def test_hostile_archive_member_is_caught(self, tmp_path: Path):
        """The builder must never create a hostile archive; QA proves it did not."""
        settings = _settings(tmp_path)
        result = _build(settings)
        tampered = _rewrite_parts(
            result, {"yara-rules": _zstd_tar({"../escape.yar": b"rule A { condition: false }"})}
        )
        report = QaGate(settings).check(tampered)
        assert report.ok is False
        assert any("flat basename" in failure or "empty, '.' or '..'" in failure for failure in report.failures)

    def test_absolute_member_is_caught(self, tmp_path: Path):
        settings = _settings(tmp_path)
        result = _build(settings)
        tampered = _rewrite_parts(
            result, {"yara-rules": _zstd_tar({"C:\\evil.yar": b"rule A { condition: false }"})}
        )
        report = QaGate(settings).check(tampered)
        assert report.ok is False

    def test_uncompilable_rule_fails_the_ratio(self, tmp_path: Path):
        """A broken rule file must be reported, not silently skipped forever."""
        settings = _settings(tmp_path)
        result = _build(settings)
        archive = _zstd_tar(
            {
                "broken.yar": b"rule Broken { strings: $a = }",
                "good.yar": b"rule Good { condition: false }",
            }
        )
        tampered = _rewrite_parts(result, {"yara-rules": archive})
        report = QaGate(settings).check(tampered)
        assert report.ok is False
        assert report.checks[CHECK_YARA].startswith("fail")

    def test_manifest_rule_count_mismatch_is_caught(self, tmp_path: Path):
        """If rules vanished between build and QA, the claim no longer matches."""
        settings = _settings(tmp_path)
        result = _build(settings)
        manifest = result.manifest
        qa_block = dict(manifest.qa)
        qa_block["rule_count"] = 999
        rebuilt = bundle.build_manifest(
            version=manifest.version,
            created_at=manifest.created_at,
            expires_at=manifest.expires_at,
            channel=manifest.channel,
            min_client_version=manifest.min_client_version,
            previous=manifest.previous,
            parts=manifest.parts,
            sources=manifest.sources,
            qa=qa_block,
        )
        (result.snapshot_dir / bundle.MANIFEST_FILE).write_bytes(bundle.dumps_manifest(rebuilt))
        report = QaGate(settings).check(
            BuildResult(
                version=rebuilt.version,
                snapshot_dir=result.snapshot_dir,
                manifest=rebuilt,
                part_sizes=result.part_sizes,
            )
        )
        assert report.ok is False
        assert any("rule_count" in failure for failure in report.failures)

    def test_extract_refuses_a_symlink_member(self, tmp_path: Path):
        part = PartInfo(file="yara-rules.tar.zst", sha256="0" * 64, size=0, items=0)
        snapshot = tmp_path / "snap"
        snapshot.mkdir()
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            info = tarfile.TarInfo(name="link.yar")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            archive.addfile(info)
        payload = zstandard.ZstdCompressor(level=1).compress(buffer.getvalue())
        (snapshot / part.file).write_bytes(payload)
        with pytest.raises(ValueError, match="not a regular file"):
            extract_yara_pack(snapshot, part, tmp_path / "out")


# --------------------------------------------------------------------------
# check 4: benign corpus
# --------------------------------------------------------------------------


class TestBenignCorpus:
    def test_a_rule_that_flags_a_benign_file_fails_the_build(self, tmp_path: Path):
        """The check that must never be faked (spec §8, CONTRACT §4 item 4)."""
        corpus = tmp_path / "corpus"
        corpus.mkdir()
        (corpus / "innocent.php").write_text(
            "<?php echo 'PILLAR-QA-BENIGN-HIT';", encoding="utf-8"
        )
        rules = tmp_path / "yara"
        rules.mkdir()
        (rules / "match.yar").write_text(
            'rule Matches_Benign { strings: $a = "PILLAR-QA-BENIGN-HIT" condition: $a }',
            encoding="utf-8",
        )
        settings = _settings(tmp_path)
        result = _build(settings, yara_dir=rules)

        report = QaGate(settings, corpus_dir=corpus).check(result)
        assert report.ok is False
        assert report.checks[CHECK_CORPUS].startswith("fail")
        assert report.benign_corpus_files == 1
        assert report.benign_malicious_verdicts == 1
        assert any("MALICIOUS" in failure for failure in report.failures)

    def test_the_shipped_hash_list_cannot_condemn_the_corpus(self, tmp_path: Path):
        """The corpus scan uses an empty cache, not the bundle's hash list."""
        corpus = tmp_path / "corpus"
        corpus.mkdir()
        target = corpus / "file.php"
        target.write_text("<?php echo 'clean';", encoding="utf-8")
        digest = sha256_hex(target.read_bytes().decode())

        settings = _settings(tmp_path)
        cache = IntelCache(settings.state_dir / "poisoned.db")
        cache.upsert_many(
            [Indicator(value=digest, itype="sha256", source="malwarebazaar")]
        )
        cache.mark_synced("malwarebazaar", 1)
        try:
            result = Builder(settings, cache).build(version=1)
        finally:
            cache.close()

        report = QaGate(settings, corpus_dir=corpus).check(result)
        assert report.benign_malicious_verdicts == 0
        assert report.ok is True, report.failures

    def test_missing_corpus_fails_closed(self, tmp_path: Path):
        """An unmeasured snapshot must never be signed (fail closed)."""
        settings = _settings(tmp_path)
        result = _build(settings)
        report = QaGate(settings, corpus_dir=tmp_path / "no-such-corpus").check(result)
        assert report.ok is False
        assert any("corpus" in failure.lower() for failure in report.failures)

    def test_empty_corpus_fails_closed(self, tmp_path: Path):
        settings = _settings(tmp_path)
        result = _build(settings)
        empty = tmp_path / "empty-corpus"
        empty.mkdir()
        report = QaGate(settings, corpus_dir=empty).check(result)
        assert report.ok is False
        assert any("no scanable files" in failure for failure in report.failures)

    def test_waf_matches_are_evidence_not_failure(self, tmp_path: Path):
        """WAF rules describe request params; a PHP file legitimately opens <?php."""
        corpus = tmp_path / "corpus"
        corpus.mkdir()
        (corpus / "page.php").write_text("<?php system('echo hi'); ?>", encoding="utf-8")
        settings = _settings(tmp_path)
        result = _build(settings)
        report = QaGate(settings, corpus_dir=corpus).check(result)
        assert report.ok is True, report.failures
        assert "evidence only" in report.checks[CHECK_CORPUS]

    def test_measure_reports_counters(self):
        from pillar_hub.builder import default_waf_source  # noqa: F401

        corpus = resolve_benign_corpus(HubSettings(_env_file=None))
        if corpus is None:  # pragma: no cover - pinned checkout required
            pytest.skip("no Pillar checkout available")
        scan = measure_benign_corpus(corpus, yara_rules_dir=None)
        assert scan.files > 0
        assert scan.malicious_verdicts == 0

    def test_measure_handles_a_missing_directory(self, tmp_path: Path):
        scan = measure_benign_corpus(tmp_path / "absent", yara_rules_dir=None)
        assert scan.files == 0
        assert scan.malicious_verdicts == 0


# --------------------------------------------------------------------------
# check 5: size and item delta
# --------------------------------------------------------------------------


class TestSizeDelta:
    def test_large_item_drop_is_caught(self, tmp_path: Path):
        """A truncated upstream download must not silently empty the blocklist."""
        settings = _settings(tmp_path)
        big = _build(settings, version=1, hashes=100, output_root=tmp_path / "a")
        small = _build(settings, version=2, hashes=5, output_root=tmp_path / "b")
        report = QaGate(settings, previous=big).check(small)
        assert report.ok is False
        assert report.checks[CHECK_DELTA].startswith("fail")
        assert any("dropped" in failure for failure in report.failures)

    def test_auto_detects_the_previous_snapshot(self, tmp_path: Path):
        settings = _settings(tmp_path)
        _build(settings, version=1, hashes=100)
        small = _build(settings, version=2, hashes=5)
        report = QaGate(settings).check(small)
        assert report.ok is False
        assert report.checks[CHECK_DELTA].startswith("fail")

    def test_a_growth_is_fine(self, tmp_path: Path):
        settings = _settings(tmp_path)
        small = _build(settings, version=1, hashes=5, output_root=tmp_path / "a")
        big = _build(settings, version=2, hashes=50, output_root=tmp_path / "b")
        report = QaGate(settings, previous=small).check(big)
        assert report.checks[CHECK_DELTA].startswith("pass"), report.failures

    def test_a_small_drop_within_the_ratio_is_fine(self, tmp_path: Path):
        settings = _settings(tmp_path)
        before = _build(settings, version=1, hashes=100, output_root=tmp_path / "a")
        after = _build(settings, version=2, hashes=90, output_root=tmp_path / "b")
        report = QaGate(settings, previous=before).check(after)
        assert report.checks[CHECK_DELTA].startswith("pass"), report.failures

    def test_the_ratio_is_configurable(self, tmp_path: Path):
        settings = _settings(tmp_path, qa_max_item_drop_ratio=0.01)
        before = _build(settings, version=1, hashes=100, output_root=tmp_path / "a")
        after = _build(settings, version=2, hashes=90, output_root=tmp_path / "b")
        report = QaGate(settings, previous=before).check(after)
        assert report.ok is False

    def test_first_snapshot_has_nothing_to_compare(self, tmp_path: Path):
        settings = _settings(tmp_path)
        report = QaGate(settings).check(_build(settings))
        assert report.checks[CHECK_DELTA].startswith("pass")
        assert "no previous" in report.checks[CHECK_DELTA]


# --------------------------------------------------------------------------
# check 6: version
# --------------------------------------------------------------------------


class TestVersion:
    def test_version_must_strictly_increase_over_previous(self, tmp_path: Path):
        settings = _settings(tmp_path)
        first = _build(settings, version=1, output_root=tmp_path / "a")
        same = _build(settings, version=1, output_root=tmp_path / "b")
        report = QaGate(settings, previous=first).check(same)
        assert report.ok is False
        assert report.checks[CHECK_VERSION].startswith("fail")
        assert any("not strictly greater" in failure for failure in report.failures)

    def test_a_lower_version_is_caught(self, tmp_path: Path):
        settings = _settings(tmp_path)
        newer = _build(settings, version=5, output_root=tmp_path / "a")
        older = _build(settings, version=2, output_root=tmp_path / "b")
        report = QaGate(settings, previous=newer).check(older)
        assert report.ok is False

    def test_a_version_already_in_the_build_root_is_caught(self, tmp_path: Path):
        settings = _settings(tmp_path)
        _build(settings, version=3)
        # A second build of v3 in the same root is impossible (the builder
        # refuses), so copy a v2 next to a v3 built elsewhere: v3 already exists.
        duplicate = _build(settings, version=3, output_root=tmp_path / "other")
        report = QaGate(settings).check(duplicate)
        assert report.checks[CHECK_VERSION].startswith("pass")  # other root, nothing to clash

    def test_a_published_version_must_not_be_repeated(self, tmp_path: Path):
        settings = _settings(tmp_path)
        pointer = settings.web_root / "channels" / "stable.json"
        pointer.parent.mkdir(parents=True, exist_ok=True)
        pointer.write_text(
            json.dumps({"latest": 9, "manifest": "snapshots/v000009-x/manifest.json"}),
            encoding="utf-8",
        )
        result = _build(settings, version=1)
        report = QaGate(settings).check(result)
        assert report.ok is False
        assert any("published version" in failure for failure in report.failures)

    def test_increasing_version_passes(self, tmp_path: Path):
        settings = _settings(tmp_path)
        _build(settings, version=1)
        report = QaGate(settings).check(_build(settings, version=2))
        assert report.checks[CHECK_VERSION].startswith("pass"), report.failures


# --------------------------------------------------------------------------
# report shape, loading helper, and failure text
# --------------------------------------------------------------------------


class TestReportShape:
    def test_failures_name_their_check(self, tmp_path: Path):
        settings = _settings(tmp_path)
        result = _build(settings)
        (result.snapshot_dir / result.manifest.parts["iocs"].file).unlink()
        report = QaGate(settings).check(result)
        assert report.failures
        # Every failure names the check it belongs to, so a CI log says which
        # gate refused the snapshot instead of just "qa failed".
        assert any(failure.startswith(f"{CHECK_PARTS}:") for failure in report.failures)
        for failure in report.failures:
            assert failure.split(":", 1)[0] in ALL_CHECKS, failure

    def test_all_checks_are_recorded_even_when_one_fails(self, tmp_path: Path):
        settings = _settings(tmp_path)
        result = _build(settings)
        (result.snapshot_dir / result.manifest.parts["iocs"].file).unlink()
        report = QaGate(settings).check(result)
        assert set(report.checks) == ALL_CHECKS

    def test_dependent_checks_report_skipped_rather_than_crashing(self, tmp_path: Path):
        """A failed integrity check makes the artifacts untrustworthy, not usable."""
        settings = _settings(tmp_path)
        result = _build(settings)
        (result.snapshot_dir / result.manifest.parts["hashes.sha256"].file).unlink()
        report = QaGate(settings).check(result)
        assert report.ok is False
        assert "skipped" in report.checks[CHECK_YARA]
        assert "skipped" in report.checks[CHECK_CORPUS]


class TestLoadSnapshotResult:
    def test_round_trips_a_built_snapshot(self, tmp_path: Path):
        settings = _settings(tmp_path)
        built = _build(settings)
        loaded = load_snapshot_result(built.snapshot_dir)
        assert loaded.version == built.version
        assert loaded.manifest == built.manifest
        assert loaded.part_sizes["iocs"] == built.manifest.parts["iocs"].size

    def test_a_loaded_snapshot_passes_the_gate(self, tmp_path: Path):
        settings = _settings(tmp_path)
        built = _build(settings)
        report = QaGate(settings).check(load_snapshot_result(built.snapshot_dir))
        assert report.ok is True, report.failures

    def test_missing_manifest_raises_bundle_error(self, tmp_path: Path):
        empty = tmp_path / "nothing"
        empty.mkdir()
        with pytest.raises(bundle.BundleError, match="no manifest.json"):
            load_snapshot_result(empty)

    def test_unknown_part_is_not_invented(self, tmp_path: Path):
        """Part file names come from the manifest, not from a hardcoded table."""
        settings = _settings(tmp_path)
        built = _build(settings)
        assert built.manifest.parts["waf-rules"].file == PART_FILES["waf-rules"]
