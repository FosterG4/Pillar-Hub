"""Tests for the structured rule collector (``pillar_hub.collect.rules``).

No network: every test builds a synthetic source tree in ``tmp_path`` and drives
:func:`pillar_hub.collect.rules.fetch.fetch_source` either directly or through a
mock ``httpx`` transport. The synthetic rules are trivial and match only the
marker string ``PILLAR-TEST-MARKER`` (``AGENTS.md``: no real malware, synthetic
samples only).

The properties protected here are the ones a later refactor would quietly lose:

* a source cannot smuggle an absolute path, ``..``, a symlink or a drive letter
  into the tarball (H0 §2b D2 — the client will trust structure);
* ``include``/``exclude`` use real globstar semantics, so ``**/*.yar`` matches a
  top-level file (``fnmatch`` alone does not);
* a rule that uses ``include`` is rejected with the compiler's reason, not
  rewritten (H0 C6);
* the tree is deterministic, and its ``generated_at`` only advances when content
  changes;
* ``INDEX.json`` is exactly HC-3's shape.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
import zipfile
from pathlib import Path

import httpx
import pytest
import yara

from pillar_hub.collect.rules import fetch as fetch_module
from pillar_hub.collect.rules import index as index_module
from pillar_hub.collect.rules import normalize
from pillar_hub.collect.rules.collector import CollectError, collect_rules, load_index
from pillar_hub.collect.rules.compile_check import (
    compile_sources,
    duplicate_rule_names,
    rule_names,
)
from pillar_hub.collect.rules.fetch import (
    FetchedFile,
    FetchedSource,
    FetchError,
    fetch_source,
)
from pillar_hub.collect.rules.sources import (
    KIND_GIT,
    KIND_RELEASE_ASSET,
    Source,
    SourcesError,
    parse_sources,
)

#: A trivial rule that matches nothing real. The marker mirrors the spec's
#: convention and keeps every fixture obviously synthetic.
SIMPLE_RULE = """rule Pillar_Test_{name}
{{
    meta:
        description = "synthetic test rule"
    strings:
        $a = "PILLAR-TEST-MARKER-{name}"
    condition:
        $a
}}
"""

#: A valid 40-hex sha, so a ``Source`` validates without pretending to be real.
FAKE_REF = "a" * 40

#: A valid 64-hex sha256 for a release asset.
FAKE_SHA256 = "b" * 64


def _rule(name: str) -> bytes:
    return SIMPLE_RULE.format(name=name).encode("utf-8")


def _compiled_file(*, source_id: str, path: str, name: str):
    """Build a ``CompiledFile`` with a distinct rule body."""
    from pillar_hub.collect.rules.compile_check import CompiledFile

    return CompiledFile(
        source_id=source_id, path=path, data=_rule(name), rule_names=(f"Pillar_Test_{name}",)
    )


def _git_source(**overrides: object) -> Source:
    """A minimal valid git source; overrides replace declared fields."""
    fields: dict[str, object] = {
        "id": "test-source",
        "repo": "example/rules",
        "license": "MIT",
        "attribution": "Test Author",
        "default_tier": "extended",
        "kind": KIND_GIT,
        "ref": FAKE_REF,
        "include": ("**/*.yar",),
        "exclude": (),
    }
    fields.update(overrides)
    return Source(**fields)  # type: ignore[arg-type]


def _tar_gz(files: dict[str, bytes], *, root: str = "rules-deadbeef") -> bytes:
    """Build a gzipped tar shaped like a GitHub codeload archive."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(name=f"{root}/{name}")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _tar_with_member(member: tarfile.TarInfo, data: bytes, *, root: str = "r-1") -> bytes:
    """Build a gzipped tar containing exactly one pre-built member."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        member.name = f"{root}/{member.name}" if not member.name.startswith("/") else member.name
        archive.addfile(member, io.BytesIO(data))
    return buffer.getvalue()


def _client(payload: bytes) -> httpx.Client:
    """An httpx client whose every request returns ``payload``."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=payload)

    return httpx.Client(transport=httpx.MockTransport(handler))


# ---------------------------------------------------------------------------
# sources.toml
# ---------------------------------------------------------------------------


class TestSourcesConfig:
    def test_the_shipped_sources_file_is_valid(self):
        """The file the hub actually ships must load and be fully pinned."""
        from pillar_hub.collect.rules.sources import load_sources

        sources = load_sources()
        assert sources, "the shipped sources.toml declares no source"
        ids = [source.id for source in sources]
        assert ids == sorted(set(ids)) or len(ids) == len(set(ids))
        for source in sources:
            assert source.default_tier in {"core", "extended"}
            if source.kind == KIND_GIT:
                assert source.ref is not None and len(source.ref) == 40
            else:
                assert source.asset_sha256 is not None and len(source.asset_sha256) == 64

    def test_a_branch_name_is_rejected(self):
        """A moving ref is the supply-chain hole pinning closes."""
        with pytest.raises(SourcesError, match="branch name"):
            _git_source(ref="main")

    def test_an_abbreviated_sha_is_rejected(self):
        with pytest.raises(SourcesError, match="40-hex"):
            _git_source(ref="abc1234")

    def test_a_tag_is_rejected_as_a_ref(self):
        with pytest.raises(SourcesError, match="40-hex"):
            _git_source(ref="v1.2.3")

    def test_an_invalid_id_is_rejected(self):
        with pytest.raises(SourcesError, match=r"\[a-z0-9-\]\+"):
            _git_source(id="Not Valid")

    def test_an_invalid_repo_is_rejected(self):
        with pytest.raises(SourcesError, match="owner/name"):
            _git_source(repo="../../etc")

    def test_a_bad_tier_is_rejected(self):
        with pytest.raises(SourcesError, match="default_tier"):
            _git_source(default_tier="trusted")

    def test_a_release_asset_needs_its_pin_fields(self):
        with pytest.raises(SourcesError, match="asset_sha256"):
            _git_source(kind=KIND_RELEASE_ASSET, ref=None, tag="20260101", asset="a.zip")

    def test_duplicate_ids_are_rejected(self):
        entry = {
            "id": "dup",
            "repo": "o/n",
            "ref": FAKE_REF,
            "include": ["**/*.yar"],
            "license": "MIT",
            "attribution": "A",
            "default_tier": "extended",
        }
        with pytest.raises(SourcesError, match="duplicate source id"):
            parse_sources({"source": [entry, dict(entry)]})

    def test_a_missing_source_array_is_rejected(self):
        with pytest.raises(SourcesError, match=r"\[\[source\]\]"):
            parse_sources({})

    def test_a_missing_license_names_the_source(self):
        with pytest.raises(SourcesError, match="test-source"):
            parse_sources(
                {
                    "source": [
                        {
                            "id": "test-source",
                            "repo": "o/n",
                            "ref": FAKE_REF,
                            "include": ["**/*.yar"],
                            "attribution": "A",
                            "default_tier": "extended",
                        }
                    ]
                }
            )


# ---------------------------------------------------------------------------
# path and glob handling
# ---------------------------------------------------------------------------


class TestPathSelection:
    @pytest.mark.parametrize(
        "pattern,path",
        [
            ("**/*.yar", "a.yar"),
            ("**/*.yar", "Commons/a.yar"),
            ("**/*.yar", "x/y/a.yar"),
            ("data/*.yar", "data/php.yar"),
            ("yara/*_ext_vars.yar", "yara/gen_webshells_ext_vars.yar"),
            ("data/whitelists/**", "data/whitelists/x.yar"),
        ],
    )
    def test_globs_match_the_real_tree_shapes(self, pattern: str, path: str):
        """``**`` spans zero or more segments; ``fnmatch`` would fail row 1.

        Row 1 is the regression this test exists for: Python's ``fnmatch`` treats
        ``**/`` as a literal segment, so it matches ``Commons/a.yar`` but **not**
        ``a.yar`` — silently dropping every top-level rule of a source.
        """
        assert normalize.matches_any(path, [pattern]) is True

    @pytest.mark.parametrize(
        "path",
        [
            "../evil.yar",
            "a/../../evil.yar",
            "/etc/passwd.yar",
            "C:/windows/evil.yar",
            "a\\b.yar",
            "a//b.yar",
            "",
        ],
    )
    def test_unsafe_paths_are_rejected(self, path: str):
        with pytest.raises(normalize.PathRejected):
            normalize.validate_relative_path(path)

    def test_a_normal_nested_path_is_accepted(self):
        assert normalize.validate_relative_path("Commons/a.yar") == "Commons/a.yar"

    def test_a_leading_dot_slash_is_normalised_not_rejected(self):
        """HC-2 says to *strip* a leading ``./``, so this is normalised."""
        assert normalize.validate_relative_path("./a.yar") == "a.yar"

    def test_ext_vars_files_are_dropped_with_a_reason(self):
        selection = normalize.select(
            ["yara/gen_webshells_ext_vars.yar", "yara/gen_webshells.yar"],
            ("yara/*.yar",),
            (),
        )
        assert selection.kept == ("yara/gen_webshells.yar",)
        reasons = dict(selection.dropped)
        assert "external variables" in reasons["yara/gen_webshells_ext_vars.yar"]

    def test_exclude_wins_over_include(self):
        selection = normalize.select(
            ["data/php.yar", "data/whitelist.yar"], ("data/*.yar",), ("data/whitelist*.yar",)
        )
        assert selection.kept == ("data/php.yar",)
        assert dict(selection.dropped)["data/whitelist.yar"] == "matched an exclude glob"


# ---------------------------------------------------------------------------
# fetch: hostile archives
# ---------------------------------------------------------------------------


class TestFetchRejectsHostileArchives:
    def test_a_symlink_member_is_rejected(self):
        source = _git_source()
        info = tarfile.TarInfo(name="link.yar")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        payload = _tar_with_member(info, b"")
        with pytest.raises(FetchError, match="not a regular file"):
            fetch_source(source, http=_client(payload), cache_dir=None)

    def test_a_dotdot_member_is_rejected(self):
        source = _git_source()
        info = tarfile.TarInfo(name="../evil.yar")
        info.size = 4
        payload = _tar_with_member(info, b"rule")
        with pytest.raises(FetchError, match="'\\.\\.' component"):
            fetch_source(source, http=_client(payload), cache_dir=None)

    def test_an_absolute_member_is_rejected(self):
        source = _git_source()
        info = tarfile.TarInfo(name="/etc/passwd.yar")
        info.size = 4
        payload = _tar_with_member(info, b"rule")
        with pytest.raises(FetchError):
            fetch_source(source, http=_client(payload), cache_dir=None)

    def test_a_download_error_is_wrapped_with_the_source_named(self):
        def boom(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("no route", request=request)

        client = httpx.Client(transport=httpx.MockTransport(boom))
        with pytest.raises(FetchError, match="test-source"):
            fetch_source(_git_source(), http=client, cache_dir=None)

    def test_a_release_asset_hash_mismatch_is_refused(self):
        source = _git_source(
            kind=KIND_RELEASE_ASSET,
            ref=None,
            tag="20260101",
            asset="pack.zip",
            asset_sha256=FAKE_SHA256,
        )
        with pytest.raises(FetchError, match="asset sha256"):
            fetch_source(source, http=_client(b"not the pinned bytes"), cache_dir=None)


class TestFetchAccepts:
    def test_a_plain_source_is_selected_and_read(self):
        payload = _tar_gz({"yara/gen_webshells.yar": _rule("A"), "README.md": b"docs"})
        fetched = fetch_source(_git_source(include=("yara/*.yar",)), http=_client(payload), cache_dir=None)
        assert [item.path for item in fetched.files] == ["yara/gen_webshells.yar"]
        assert fetched.files[0].data == _rule("A")
        assert dict(fetched.skipped)["README.md"] == "not a .yar/.yara file"

    def test_the_archive_root_directory_is_stripped(self):
        payload = _tar_gz({"data/php.yar": _rule("B")}, root="some-repo-abc123")
        fetched = fetch_source(
            _git_source(include=("data/*.yar",)), http=_client(payload), cache_dir=None
        )
        assert [item.path for item in fetched.files] == ["data/php.yar"]

    def test_the_cache_is_used_on_a_second_run(self, tmp_path: Path):
        payload = _tar_gz({"a.yar": _rule("C")})
        source = _git_source()
        first = fetch_source(source, http=_client(payload), cache_dir=tmp_path)
        calls: list[str] = []

        def counting(request: httpx.Request) -> httpx.Response:
            calls.append(str(request.url))
            return httpx.Response(500)

        second = fetch_source(source, http=httpx.Client(transport=httpx.MockTransport(counting)), cache_dir=tmp_path)
        assert calls == [], "the cache was not used; a repeat collect hit the network"
        assert [item.path for item in first.files] == [item.path for item in second.files]

    def test_a_tampered_cache_entry_is_not_trusted(self, tmp_path: Path):
        """A cached archive is verified against its recorded digest, not assumed.

        Without this the cache would be blind trust: the pin is in the file name,
        but nothing checked that the bytes on disk were still the ones we stored.
        A corrupted entry must produce a fresh download, not silently ship
        different rule content.
        """
        payload = _tar_gz({"a.yar": _rule("C")})
        source = _git_source()
        fetch_source(source, http=_client(payload), cache_dir=tmp_path)

        cached = fetch_module._cache_path(tmp_path, source)
        assert cached.is_file()
        assert fetch_module._cache_digest_path(cached).is_file()
        # Corrupt it in a way that still looks like a plausible archive prefix.
        corrupted = bytearray(cached.read_bytes())
        corrupted[40] ^= 0xFF
        cached.write_bytes(bytes(corrupted))

        calls: list[str] = []

        def counting(request: httpx.Request) -> httpx.Response:
            calls.append(str(request.url))
            return httpx.Response(200, content=payload)

        refetched = fetch_source(
            source, http=httpx.Client(transport=httpx.MockTransport(counting)), cache_dir=tmp_path
        )
        assert calls, "a tampered cache entry was trusted instead of re-downloaded"
        assert [item.path for item in refetched.files] == ["a.yar"]
        # The cache is repaired, so the next run trusts it again.
        assert fetch_module._cache_is_intact(cached)

    def test_a_cache_entry_without_a_digest_is_a_miss(self, tmp_path: Path):
        """An entry cached before digests existed has not been verified.

        One extra download is cheaper than trusting unverifiable bytes forever.
        """
        payload = _tar_gz({"a.yar": _rule("C")})
        source = _git_source()
        fetch_source(source, http=_client(payload), cache_dir=tmp_path)
        fetch_module._cache_digest_path(fetch_module._cache_path(tmp_path, source)).unlink()

        calls: list[str] = []

        def counting(request: httpx.Request) -> httpx.Response:
            calls.append(str(request.url))
            return httpx.Response(200, content=payload)

        fetch_source(
            source, http=httpx.Client(transport=httpx.MockTransport(counting)), cache_dir=tmp_path
        )
        assert calls, "a digest-less cache entry was trusted"


# ---------------------------------------------------------------------------
# per-rule splitting of a release asset
# ---------------------------------------------------------------------------


class TestReleaseAssetSplitting:
    def test_rules_without_a_licence_are_excluded(self):
        pack = (
            'rule With_License { meta: license = "Apache-2.0" '
            'strings: $a = "php webshell" condition: $a }\n'
            'rule No_License { meta: description = "php stuff" '
            'strings: $a = "php webshell" condition: $a }\n'
            'rule Null_License { meta: license = "N/A" '
            'strings: $a = "php webshell" condition: $a }\n'
        )
        kept, dropped = normalize.split_combined_rule_file(pack, filter_pattern="php")
        assert [name for name, _text in kept] == ["With_License"]
        assert normalize.rule_license(dict(kept)["With_License"]) == "Apache-2.0"
        reasons = dict(dropped)
        # A missing licence and an explicit "N/A" are both "not clearly licensed".
        assert "no clear licence" in reasons["No_License"]
        assert "no clear licence" in reasons["Null_License"]

    def test_a_brace_inside_a_string_does_not_swallow_the_pack(self):
        """Brace counting must ignore strings and comments.

        This is a real regression: naive ``str.count("{")`` on a rule whose
        ``strings`` section contains a bare ``{`` never balances, so the splitter
        consumed every following rule in the YARA Forge pack — 5,078 rules became
        176, and only 3 survived the filter instead of 105.
        """
        pack = (
            'rule First { meta: license = "MIT" '
            'strings: $a = "{" condition: $a }\n'
            'rule Second { meta: license = "MIT" '
            'strings: $b = "}" condition: $b }\n'
            'rule Third { meta: license = "MIT" '
            'strings: $c = "{" $d = "/*" condition: any of them }\n'
        )
        kept, _dropped = normalize.split_combined_rule_file(pack, filter_pattern="")
        assert [name for name, _text in kept] == ["First", "Second", "Third"]

    def test_a_brace_inside_a_comment_does_not_swallow_the_pack(self):
        pack = (
            "rule A {\n    meta:\n        license = \"MIT\"\n"
            "    /* an unbalanced brace { in a comment */\n"
            "    condition:\n        true\n}\n"
            "rule B {\n    meta:\n        license = \"MIT\"\n"
            "    // another { here\n    condition:\n        true\n}\n"
        )
        kept, _dropped = normalize.split_combined_rule_file(pack, filter_pattern="")
        assert [name for name, _text in kept] == ["A", "B"]

    def test_an_escaped_quote_does_not_end_the_string(self):
        pack = (
            'rule Esc { meta: license = "MIT" '
            r'strings: $a = "\"quoted\"" condition: $a }' + "\n"
            'rule After { meta: license = "MIT" condition: true }\n'
        )
        kept, _dropped = normalize.split_combined_rule_file(pack, filter_pattern="")
        assert [name for name, _text in kept] == ["Esc", "After"]

    def test_a_rule_outside_the_filter_is_dropped(self):
        pack = 'rule Windows_Only { meta: license = "MIT" strings: $a = "MZ" condition: $a }\n'
        kept, dropped = normalize.split_combined_rule_file(pack, filter_pattern="php|webshell")
        assert kept == []
        assert dropped and dropped[0][0] == "Windows_Only"

    def test_a_quote_inside_a_regex_does_not_swallow_the_pack(self):
        """A regex literal is its own lexical context, like a string.

        This is a real regression found in review. ``_rule_block_end`` tracked
        strings and comments but not ``/.../``, so a regex holding a `"` —
        ``/href="[^"]+"/``, routine in webshell rules — put the scanner into a
        string state that never closed. The rule's own ``strings`` section then
        never balanced, and every following rule was lost with no error.
        Reproduced on a valid 3-rule pack: only 2 came back.
        """
        pack = (
            'rule First { meta: license = "MIT" '
            'strings: $a = /href="[^"]+"/ condition: $a }\n'
            'rule Second { meta: license = "MIT" '
            'strings: $b = /["\']/ condition: $b }\n'
            'rule Third { meta: license = "MIT" '
            'strings: $c = "three" condition: $c }\n'
        )
        kept, _dropped = normalize.split_combined_rule_file(pack, filter_pattern="")
        assert [name for name, _text in kept] == ["First", "Second", "Third"]

    def test_a_regex_char_class_a_slash_does_not_end_the_literal(self):
        """``[/]`` is a character class, not the end of the regex.

        An escaped slash (``\\/``) and a class containing one both keep the
        literal open; treating either as the terminator would desynchronise the
        rest of the file exactly like the quote case.
        """
        pack = (
            'rule With_Slash { meta: license = "MIT" '
            r'strings: $a = /a[/]b/ $b = /x\/y/ condition: any of them }' + "\n"
            'rule After { meta: license = "MIT" condition: true }\n'
        )
        kept, _dropped = normalize.split_combined_rule_file(pack, filter_pattern="")
        assert [name for name, _text in kept] == ["With_Slash", "After"]

    def test_private_and_global_rules_are_dropped_with_a_reason(self):
        """Their meaning depends on the compilation unit they were written in.

        Split into its own file, a ``private`` rule becomes an ordinary rule —
        so it starts reporting matches nobody asked for — and a ``global`` rule
        stops gating its siblings while it now gates the whole pack. Shipping
        either would change what the client detects, so both are excluded and the
        reason is recorded rather than the rules being silently shipped.
        """
        pack = (
            'rule Plain { meta: license = "MIT" condition: true }\n'
            'private rule Hidden { meta: license = "MIT" condition: true }\n'
            'global rule Gate { meta: license = "MIT" condition: true }\n'
        )
        kept, dropped = normalize.split_combined_rule_file(pack, filter_pattern="")
        assert [name for name, _text in kept] == ["Plain"]
        reasons = dict(dropped)
        assert "private/global" in reasons["Hidden"]
        assert "private/global" in reasons["Gate"]

    def test_imports_are_carried_into_every_split_rule(self):
        pack = (
            'import "pe"\n\n'
            'rule Uses_Pe { meta: license = "MIT" condition: pe.is_pe }\n'
        )
        kept, _dropped = normalize.split_combined_rule_file(pack, filter_pattern="")
        text = dict(kept)["Uses_Pe"]
        assert text.startswith('import "pe"')

    @pytest.mark.parametrize(
        "regex_line",
        [
            r'$a = /href="[^"]+"/',           # a quote inside the regex
            r'$a = /["\']/',                  # nothing but quotes
            r'$a = /<a\s+href="[^"]*wp">/',   # a realistic webshell signature
            r'$a = /x\/y/',                   # an escaped slash
            r'$a = /[{}]/',                   # braces inside a class
            r'$a = /\(eval\)/',               # escaped parens
        ],
    )
    def test_the_splitter_recovers_every_rule_of_a_valid_pack(self, regex_line: str) -> None:
        """Cross-check: the split must return as many rules as the source declares.

        This is the mechanical check the review asked for. It builds a YARA-valid
        pack, asserts YARA itself accepts it (so a failure cannot be blamed on the
        fixture), then requires the splitter to hand back all three rules. A
        desynchronised scanner shows up here as a missing rule rather than as a
        silent gap in the shipped bundle.
        """
        pack = (
            'rule First {\n    meta:\n        license = "MIT"\n'
            '    strings:\n        $z = "one"\n    condition:\n        $z\n}\n'
            "rule Second {\n    meta:\n        license = \"MIT\"\n"
            f"    strings:\n        {regex_line}\n    condition:\n        $a\n}}\n"
            'rule Third {\n    meta:\n        license = "MIT"\n'
            '    strings:\n        $y = "three"\n    condition:\n        $y\n}\n'
        )
        # The pack must be valid YARA, or the fixture is at fault rather than the splitter.
        yara.compile(source=pack)

        kept, _dropped = normalize.split_combined_rule_file(pack, filter_pattern="")
        assert [name for name, _text in kept] == ["First", "Second", "Third"]

    def test_a_top_level_include_travels_with_every_rule(self, tmp_path: Path):
        """The split must not silently drop a dependency.

        Attaching the include keeps the rule honest: the compile check then rejects
        it with the compiler's own "can't open include file", which is the truth
        (H0 C6 -- drop it and report it, never rewrite it).
        """
        pack = 'include "other.yar"\nrule Wrapper { meta: license = "MIT" condition: true }\n'
        kept, dropped = normalize.split_combined_rule_file(pack, filter_pattern="")
        assert dropped == []
        text = dict(kept)["Wrapper"]
        assert text.startswith('include "other.yar"')

        fetched = FetchedSource(
            source=_git_source(),
            files=(FetchedFile(path="wrapper.yar", data=text.encode()),),
        )
        report = compile_sources((fetched,), work_dir=tmp_path)
        assert report.compiled == ()
        assert "include" in report.rejected[0].reason.lower()


# ---------------------------------------------------------------------------
# compile check
# ---------------------------------------------------------------------------


class TestCompileCheck:
    def test_a_good_file_compiles_and_a_broken_one_is_rejected(self, tmp_path: Path):
        fetched = FetchedSource(
            source=_git_source(),
            files=(
                FetchedFile(path="good.yar", data=_rule("Good")),
                FetchedFile(path="broken.yar", data=b"rule Broken { this is not yara }"),
            ),
        )
        report = compile_sources((fetched,), work_dir=tmp_path)
        assert [item.path for item in report.compiled] == ["good.yar"]
        assert [item.path for item in report.rejected] == ["broken.yar"]
        assert report.rejected[0].reason

    def test_a_file_that_needs_its_include_sibling_is_rejected(self, tmp_path: Path):
        """``filepaths=`` resolves ``include``; a missing sibling must reject.

        This is the ``php-malware-finder`` shape: the whitelists are excluded, so
        ``data/php.yar`` cannot compile standalone. It must be *rejected with a
        reason*, never rewritten or silently shipped.
        """
        fetched = FetchedSource(
            source=_git_source(),
            files=(
                FetchedFile(
                    path="data/php.yar",
                    data=b'include "whitelist.yar"\nrule Needs_Whitelist { condition: true }\n',
                ),
            ),
        )
        report = compile_sources((fetched,), work_dir=tmp_path)
        assert report.compiled == ()
        assert report.rejected[0].path == "data/php.yar"
        assert "include" in report.rejected[0].reason.lower()

    def test_include_resolves_when_the_sibling_is_shipped(self, tmp_path: Path):
        fetched = FetchedSource(
            source=_git_source(),
            files=(
                FetchedFile(path="lib.yar", data=b"rule Lib_Rule { condition: false }\n"),
                FetchedFile(
                    path="main.yar",
                    data=b'include "lib.yar"\nrule Main_Rule { condition: true }\n',
                ),
            ),
        )
        report = compile_sources((fetched,), work_dir=tmp_path)
        assert sorted(item.path for item in report.compiled) == ["lib.yar", "main.yar"]

    def test_duplicate_rule_names_across_sources_are_reported(self, tmp_path: Path):
        """The collision must be visible; the flat layout made it silent."""
        one = FetchedSource(
            source=_git_source(id="one"),
            files=(FetchedFile(path="a.yar", data=_rule("Shared")),),
        )
        two = FetchedSource(
            source=_git_source(id="two"),
            files=(FetchedFile(path="b.yar", data=_rule("Shared")),),
        )
        report = compile_sources((one, two), work_dir=tmp_path)
        # The namespace differs, so it compiles; the *rule name* still collides
        # for a client that flattens while bisecting.
        names = [item.path for item in report.compiled]
        assert sorted(names) == ["a.yar", "b.yar"]
        duplicates = duplicate_rule_names(report.compiled)
        assert [name for name, _where in duplicates] == ["Pillar_Test_Shared"]

    def test_rule_names_parses_private_and_global_rules(self):
        text = "private rule A { condition: true }\nrule B { condition: true }\n"
        assert rule_names(text) == ("A", "B")


class TestBothCompilePathsAgree:
    """Finding 3: collect-time and build/QA-time must compile the same set.

    They used to disagree: the collector compiled with ``filepaths=`` (which resolves
    ``include`` relative to the file) while ``MemberEngine`` compiled with
    ``sources=`` (no base directory, so every ``include`` failed). A wrapper file
    therefore compiled at collection and was counted as *skipped* at build and QA —
    the same pack described two different ways. These tests pin them together.
    """

    def _files(self):
        # A rule, a sibling-included rule, and a wrapper that includes from a
        # subdirectory -- the exact Pressidium shape.
        return (
            FetchedFile(path="Commons/lib.yar", data=b"rule Lib_Rule { condition: true }\n"),
            FetchedFile(
                path="Commons/uses_lib.yar",
                data=b'include "lib.yar"\nrule Uses_Lib { condition: true }\n',
            ),
            FetchedFile(
                path="wrapper.yar",
                data=b'include "Commons/lib.yar"\nrule Wrapper { condition: true }\n',
            ),
            FetchedFile(path="plain.yar", data=b"rule Plain { condition: true }\n"),
        )

    def test_a_file_with_a_shipped_include_compiles_in_both_paths(self, tmp_path: Path):
        from pillar_hub.collect.rules.compile_check import MemberEngine

        fetched = FetchedSource(source=_git_source(), files=self._files())
        report = compile_sources((fetched,), work_dir=tmp_path)
        collected = {item.path for item in report.compiled}
        assert len(collected) == 4, report.rejected

        members = tuple(
            (f"yara-rules/test-source/{item.path}", item.data) for item in self._files()
        )
        engine = MemberEngine(members=members, strip_prefix="yara-rules/")
        assert engine.skipped_count == 0, engine._skipped_names
        assert engine.rule_count == 4

        # Compare on the namespace the client will use (HC-5).
        build_namespaces = set(engine._namespaced_sources())
        collect_namespaces = {
            f"test-source/{path.rsplit('/', 1)[-1]}" for path in collected
        }
        assert collect_namespaces == build_namespaces

    def test_a_file_with_a_MISSING_include_is_rejected_in_both_paths(self, tmp_path: Path):
        from pillar_hub.collect.rules.compile_check import MemberEngine

        files = (
            FetchedFile(
                path="needs_missing.yar",
                data=b'include "nothere.yar"\nrule Orphan { condition: true }\n',
            ),
        )
        fetched = FetchedSource(source=_git_source(), files=files)
        report = compile_sources((fetched,), work_dir=tmp_path)
        assert report.compiled == ()
        assert "include" in report.rejected[0].reason.lower()

        members = tuple((f"yara-rules/test-source/{f.path}", f.data) for f in files)
        engine = MemberEngine(members=members, strip_prefix="yara-rules/")
        assert engine.skipped_count == 1
        assert engine.rule_count == 0

    def test_the_engine_uses_the_client_namespace_not_the_raw_path(self, tmp_path: Path):
        """HC-5: ``<source_id>/<basename>``, which is what carries ``rule_source``."""
        from pillar_hub.collect.rules.compile_check import MemberEngine

        members = tuple(
            (f"yara-rules/test-source/{item.path}", item.data) for item in self._files()
        )
        engine = MemberEngine(members=members, strip_prefix="yara-rules/")
        assert set(engine._namespaced_sources()) == {
            "test-source/lib.yar",
            "test-source/uses_lib.yar",
            "test-source/wrapper.yar",
            "test-source/plain.yar",
        }

    def test_an_include_duplicates_the_rule_into_the_including_namespace(self, tmp_path: Path):
        """Documented consequence of YARA ``include``, and why it matters for hits.

        A wrapper that includes a broad rule executes it under the wrapper's own
        namespace, so the corpus gate sees the broad rule fire even when the wrapper
        itself defines nothing. That is why the denylist has to cover the *consumers*
        as well as the rule's own file.
        """
        from pillar_hub.collect.rules.compile_check import MemberEngine

        members = (
            (
                "yara-rules/test-source/lib.yar",
                b'rule Broad_Lib { strings: $a = "PILLAR-TEST-MARKER-lib" condition: $a }\n',
            ),
            (
                "yara-rules/test-source/wrapper.yar",
                b'include "lib.yar"\n',
            ),
        )
        engine = MemberEngine(members=members, strip_prefix="yara-rules/")
        matches = engine.scan_data(b"PILLAR-TEST-MARKER-lib")
        namespaces = {match.namespace for match in matches}
        assert namespaces == {"test-source/lib.yar", "test-source/wrapper.yar"}


# ---------------------------------------------------------------------------
# index generation (HC-3)
# ---------------------------------------------------------------------------


class TestIndex:
    def _compiled(self, source_id: str = "test-source"):
        from pillar_hub.collect.rules.compile_check import CompiledFile

        return CompiledFile(
            source_id=source_id,
            path="sub/rule.yar",
            data=_rule("Indexed"),
            rule_names=("Pillar_Test_Indexed",),
        )

    def test_the_shape_matches_hc3_exactly(self):
        source = _git_source()
        document = index_module.build_index(
            (source,), (self._compiled(),), generated_at="2026-11-29T00:00:00Z"
        )
        assert document["index_schema"] == 1
        assert document["generated_at"] == "2026-11-29T00:00:00Z"
        entry = document["sources"][0]  # type: ignore[index]
        assert set(entry) == {"id", "ref", "license", "attribution", "tier", "files"}
        assert entry["ref"] == FAKE_REF
        assert entry["tier"] == "extended"
        file_entry = entry["files"][0]
        assert set(file_entry) == {"path", "sha256", "rule_count"}
        assert file_entry["path"] == "test-source/sub/rule.yar"
        assert file_entry["sha256"] == hashlib.sha256(_rule("Indexed")).hexdigest()
        assert file_entry["rule_count"] == 1

    def test_sources_and_files_are_sorted(self):
        from pillar_hub.collect.rules.compile_check import CompiledFile

        a = _git_source(id="aaa")
        z = _git_source(id="zzz")
        compiled = (
            CompiledFile(source_id="zzz", path="b.yar", data=_rule("Z"), rule_names=("Z",)),
            CompiledFile(source_id="aaa", path="b.yar", data=_rule("A"), rule_names=("A",)),
            CompiledFile(source_id="aaa", path="a.yar", data=_rule("A2"), rule_names=("A2",)),
        )
        document = index_module.build_index(
            (z, a), compiled, generated_at="2026-11-29T00:00:00Z"
        )
        sources = document["sources"]
        assert [entry["id"] for entry in sources] == ["aaa", "zzz"]  # type: ignore[index]
        assert [entry["path"] for entry in sources[0]["files"]] == ["aaa/a.yar", "aaa/b.yar"]  # type: ignore[index]

    def test_a_source_with_no_files_is_not_recorded(self):
        """A source that contributes nothing is omitted, never listed empty."""
        empty = _git_source(id="empty")
        used = _git_source(id="used")
        document = index_module.build_index(
            (empty, used), (self._compiled("used"),), generated_at="2026-11-29T00:00:00Z"
        )
        assert [entry["id"] for entry in document["sources"]] == ["used"]  # type: ignore[index]

    def test_an_index_with_no_contributing_source_is_refused(self):
        """An empty index would claim the bundle has sources it does not have."""
        with pytest.raises(index_module.IndexError_, match="no source contributed"):
            index_module.build_index(
                (_git_source(id="empty"),), (), generated_at="2026-11-29T00:00:00Z"
            )

    def test_serialization_is_canonical(self):
        document = index_module.build_index(
            (_git_source(),), (self._compiled(),), generated_at="2026-11-29T00:00:00Z"
        )
        raw = index_module.dumps_index(document)
        parsed = json.loads(raw)
        expected = json.dumps(
            parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        assert raw == expected

    def test_generated_at_is_stable_when_content_is_unchanged(self):
        document = index_module.build_index(
            (_git_source(),), (self._compiled(),), generated_at=""
        )
        first = index_module.resolve_generated_at(document, None)
        stamped = index_module.build_index(
            (_git_source(),), (self._compiled(),), generated_at=first
        )
        again = index_module.resolve_generated_at(
            document, index_module.dumps_index(stamped)
        )
        assert again == first, "an unchanged tree got a new timestamp; the build is not idempotent"

    def test_generated_at_advances_when_content_changes(self):
        first_doc = index_module.build_index(
            (_git_source(),), (self._compiled(),), generated_at="2026-01-01T00:00:00Z"
        )
        raw = index_module.dumps_index(first_doc)
        changed = index_module.build_index(
            (_git_source(),),
            (
                _compiled_file(
                    source_id="test-source", path="sub/rule.yar", name="Different"
                ),
            ),
            generated_at="",
        )
        assert index_module.resolve_generated_at(changed, raw) != "2026-01-01T00:00:00Z"

    def test_a_tier_override_cannot_promote_a_source_to_core(self):
        with pytest.raises(index_module.IndexError_, match="cannot promote"):
            index_module.expand_tier_overrides((_git_source(),), {"test-source": "core"})

    def test_notice_lists_every_pinned_source(self):
        text = index_module.render_notice(
            (_git_source(),), generated_at="2026-11-29T00:00:00Z"
        )
        assert "source: test-source" in text
        assert "example/rules" in text
        assert FAKE_REF in text
        assert "MIT" in text
        assert "Test Author" in text


# ---------------------------------------------------------------------------
# end-to-end collect
# ---------------------------------------------------------------------------


class TestCollect:
    def _collect(self, tmp_path: Path, payload: bytes, **overrides: object):
        return collect_rules(
            rules_dir=tmp_path / "rules",
            sources=(_git_source(**overrides),),
            cache_dir=tmp_path / "cache",
            http=_client(payload),
        )

    def test_it_writes_the_hc2_tree(self, tmp_path: Path):
        payload = _tar_gz({"yara/a.yar": _rule("One"), "yara/b.yar": _rule("Two")})
        report = self._collect(tmp_path, payload, include=("yara/*.yar",))
        root = tmp_path / "rules"
        assert (root / "INDEX.json").is_file()
        assert (root / "NOTICE.txt").is_file()
        assert (root / "test-source" / "yara" / "a.yar").is_file()
        assert report.total_files == 2
        document = load_index(root)
        assert document is not None
        paths = [entry["path"] for entry in document["sources"][0]["files"]]  # type: ignore[index]
        assert paths == ["test-source/yara/a.yar", "test-source/yara/b.yar"]

    def test_a_second_collect_is_byte_identical(self, tmp_path: Path):
        payload = _tar_gz({"yara/a.yar": _rule("One")})
        first = self._collect(tmp_path, payload, include=("yara/*.yar",))
        index_bytes = (tmp_path / "rules" / "INDEX.json").read_bytes()
        notice_bytes = (tmp_path / "rules" / "NOTICE.txt").read_bytes()

        second = self._collect(tmp_path, payload, include=("yara/*.yar",))
        assert second.generated_at == first.generated_at
        assert (tmp_path / "rules" / "INDEX.json").read_bytes() == index_bytes
        assert (tmp_path / "rules" / "NOTICE.txt").read_bytes() == notice_bytes

    def test_an_empty_source_set_raises_rather_than_emptying_the_tree(self, tmp_path: Path):
        payload = _tar_gz({"yara/a.yar": _rule("One")})
        self._collect(tmp_path, payload, include=("yara/*.yar",))
        # Now a pack with nothing compilable: the previous tree must survive, and
        # the run must fail loudly instead of shipping an empty rule set.
        # A fresh cache directory, or the first run's verified archive is reused
        # (which is correct behaviour, and would make this test vacuous).
        broken = _tar_gz({"yara/b.yar": b"rule Nope { not valid }"})
        with pytest.raises(CollectError, match="compilable|refusing"):
            collect_rules(
                rules_dir=tmp_path / "rules",
                sources=(_git_source(include=("yara/*.yar",)),),
                cache_dir=tmp_path / "cache-broken",
                http=_client(broken),
            )
        assert (tmp_path / "rules" / "test-source" / "yara" / "a.yar").is_file()

    def test_a_withdrawn_source_directory_is_removed(self, tmp_path: Path):
        payload = _tar_gz({"yara/a.yar": _rule("One")})
        collect_rules(
            rules_dir=tmp_path / "rules",
            sources=(_git_source(id="one", include=("yara/*.yar",)),),
            cache_dir=tmp_path / "cache",
            http=_client(payload),
        )
        assert (tmp_path / "rules" / "one" / "yara" / "a.yar").is_file()

        collect_rules(
            rules_dir=tmp_path / "rules",
            sources=(_git_source(id="two", include=("yara/*.yar",)),),
            cache_dir=tmp_path / "cache",
            http=_client(payload),
        )
        assert not (tmp_path / "rules" / "one").exists(), (
            "a source that stopped contributing left its old rules behind"
        )
        assert (tmp_path / "rules" / "two" / "yara" / "a.yar").is_file()

    def test_the_tar_layout_is_hc2_and_deterministic(self, tmp_path: Path):
        """The builder produces ``yara-rules/...`` members, byte-stable twice."""
        from pillar_hub.builder import build_structured_yara_tar

        payload = _tar_gz({"yara/a.yar": _rule("One")})
        self._collect(tmp_path, payload, include=("yara/*.yar",))
        first, count = build_structured_yara_tar(tmp_path / "rules")
        second, count_again = build_structured_yara_tar(tmp_path / "rules")
        assert first == second, "the tarball is not deterministic"
        assert count == count_again == 1

        with tarfile.open(fileobj=io.BytesIO(first), mode="r:") as archive:
            names = [member.name for member in archive.getmembers()]
            assert names == ["yara-rules/INDEX.json", "yara-rules/NOTICE.txt", "yara-rules/test-source/yara/a.yar"]
            for member in archive.getmembers():
                assert member.mtime == 0
                assert member.uid == 0 and member.gid == 0
                assert member.uname == "" and member.gname == ""
                assert member.mode == 0o644
                assert member.type == tarfile.REGTYPE


class TestReleaseAssetCollection:
    def test_a_combined_pack_is_split_per_rule(self, tmp_path: Path):
        pack = (
            'rule Php_Shell_A { meta: license = "MIT" '
            'strings: $a = "php webshell marker" condition: $a }\n'
            'rule Unrelated_B { meta: license = "MIT" '
            'strings: $a = "totally different" condition: $a }\n'
        )
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("packages/core/yara-rules-core.yar", pack)
        payload = buffer.getvalue()
        source = Source(
            id="forge",
            repo="YARAHQ/yara-forge",
            license="per-rule",
            attribution="Forge",
            default_tier="extended",
            kind=KIND_RELEASE_ASSET,
            tag="20260101",
            asset="core.zip",
            asset_sha256=hashlib.sha256(payload).hexdigest(),
            include=("**/*.yar",),
            filter="php|webshell",
        )
        report = collect_rules(
            rules_dir=tmp_path / "rules",
            sources=(source,),
            cache_dir=None,
            http=_client(payload),
        )
        assert report.total_files == 1
        assert (tmp_path / "rules" / "forge" / "Php_Shell_A.yar").is_file()
        assert not (tmp_path / "rules" / "forge" / "Unrelated_B.yar").exists()
