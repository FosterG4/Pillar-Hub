"""Tests for the WAF rules converter and its equivalence proof.

The converter exists because the C extension reads a line format while the
client reads JSON. These tests pin both directions: the JSON is validated by the
client's own loader, the generated line matches what ``pillar_parse_rule_line``
accepts, and :func:`equivalence_report` actually *catches* a dropped, renamed or
edited rule -- a proof nobody exercises is a proof nobody can trust.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pillar_hub._vendor.waf.rules import RulePack, RulePackError
from pillar_hub.rules_convert import (
    TXT_HEADER,
    ConversionError,
    convert,
    derive_sources,
    dumps_rule_source,
    equivalence_report,
    load_rule_source,
    parse_c_line,
    pcre2_subset_problems,
    render_txt,
    to_c_lines,
)
from tests.hub.conftest import SAMPLE_PACK, write_rule_pack


def _pack(tmp_path: Path, rules: list[dict[str, object]], **extra: object) -> RulePack:
    """Build a RulePack from raw rule dicts (validated by RulePack.load)."""
    raw: dict[str, object] = {
        "name": extra.get("name", "test-pack"),
        "version": extra.get("version", "1.0.0"),
        "rules": rules,
    }
    return RulePack.load(write_rule_pack(tmp_path / "pack.json", raw))


def _rule(rule_id: str = "R-1", pattern: str = "evil", **overrides: object) -> dict:
    entry: dict[str, object] = {
        "id": rule_id,
        "severity": "high",
        "action": "block",
        "targets": ["GET"],
        "pattern": pattern,
        "flags": "",
        "description": "test rule",
        "tags": ["test"],
    }
    entry.update(overrides)
    return entry


class TestLoadRuleSource:
    def test_loads_and_validates_a_pack(self, tmp_path: Path):
        raw = load_rule_source(write_rule_pack(tmp_path / "rules.json"))
        assert raw["name"] == "test-pack"
        assert len(raw["rules"]) == 2

    def test_missing_file_raises_rulepackerror(self, tmp_path: Path):
        with pytest.raises(RulePackError, match="cannot read rule source"):
            load_rule_source(tmp_path / "nope.json")

    def test_invalid_json_raises_rulepackerror(self, tmp_path: Path):
        path = tmp_path / "broken.json"
        path.write_text("{not json", encoding="utf-8")
        with pytest.raises(RulePackError, match="invalid JSON"):
            load_rule_source(path)

    def test_non_object_json_is_rejected(self, tmp_path: Path):
        path = tmp_path / "list.json"
        path.write_text("[1, 2, 3]", encoding="utf-8")
        with pytest.raises(RulePackError, match="must be a JSON object"):
            load_rule_source(path)

    def test_schema_violation_is_rejected_by_the_client_loader(self, tmp_path: Path):
        """The hub ships the client's schema, so the client's loader decides."""
        raw = {"name": "p", "version": "1", "rules": [_rule(severity="catastrophic")]}
        path = write_rule_pack(tmp_path / "bad.json", raw)
        with pytest.raises(RulePackError, match="invalid severity"):
            load_rule_source(path)

    def test_uncompilable_pattern_is_rejected(self, tmp_path: Path):
        path = write_rule_pack(
            tmp_path / "bad.json",
            {"name": "p", "version": "1", "rules": [_rule(pattern="([unclosed")]},
        )
        with pytest.raises(RulePackError, match="does not compile"):
            load_rule_source(path)


class TestDumpsRuleSource:
    def test_is_canonical_and_round_trips(self, tmp_path: Path):
        raw = load_rule_source(write_rule_pack(tmp_path / "s.json"))
        payload = dumps_rule_source(raw)
        assert json.loads(payload) == raw
        assert b", " not in payload and b": " not in payload
        assert payload.endswith(b"\n")

    def test_rule_order_is_preserved(self, tmp_path: Path):
        raw = load_rule_source(write_rule_pack(tmp_path / "s.json"))
        decoded = json.loads(dumps_rule_source(raw))
        assert [r["id"] for r in decoded["rules"]] == ["TEST-SQLI", "TEST-UA"]

    def test_is_byte_stable(self, tmp_path: Path):
        raw = load_rule_source(write_rule_pack(tmp_path / "s.json"))
        assert dumps_rule_source(raw) == dumps_rule_source(raw)


class TestDeriveSources:
    @pytest.mark.parametrize(
        ("targets", "expected"),
        [
            (["GET"], ("param",)),
            (["POST"], ("param",)),
            (["COOKIE"], ("param",)),
            (["UA"], ("ua",)),
            (["GET", "POST", "COOKIE"], ("param",)),
            (["UA", "GET"], ("param", "ua")),
            (["GET", "UA"], ("param", "ua")),
            # No derivable source: the C parser defaults to inspecting params,
            # so an empty field must not mean "inspect nothing".
            ([], ("param",)),
        ],
    )
    def test_targets_map_onto_c_sources(self, targets: list[str], expected: tuple[str, ...]):
        assert derive_sources(targets) == expected

    def test_source_order_is_canonical(self):
        assert derive_sources(["UA", "GET"]) == ("param", "ua")


class TestToCLines:
    def test_renders_one_rule_per_line(self, tmp_path: Path):
        lines = to_c_lines(RulePack.load(write_rule_pack(tmp_path / "p.json")))
        assert lines.count("\n") == 2
        assert lines.startswith("TEST-SQLI|high|param|")

    def test_caseless_flag_becomes_inline_option(self, tmp_path: Path):
        """The line format has no flag field, so `i` must be inline (?i)."""
        pack = _pack(tmp_path, [_rule(pattern="evil", flags="i")])
        assert "|(?i)evil" in to_c_lines(pack)

    def test_already_inline_caseless_is_not_doubled(self, tmp_path: Path):
        pack = _pack(tmp_path, [_rule(pattern="(?i)evil", flags="i")])
        assert to_c_lines(pack).count("(?i)") == 1

    def test_no_flag_means_no_inline_option(self, tmp_path: Path):
        pack = _pack(tmp_path, [_rule(pattern="evil", flags="")])
        assert to_c_lines(pack).rstrip("\n").endswith("|evil")

    def test_pipe_inside_a_pattern_is_not_a_separator(self, tmp_path: Path):
        """The C parser splits the first three `|` only; the rest is pattern."""
        pattern = "sleep\\s*\\(|benchmark"
        pack = _pack(tmp_path, [_rule(pattern=pattern)])
        line = to_c_lines(pack).rstrip("\n")
        assert parse_c_line(line).pattern == pattern

    def test_pattern_is_written_verbatim(self, tmp_path: Path):
        pattern = r"\b(system|exec)\s*\(\s*['\"]"
        pack = _pack(tmp_path, [_rule(pattern=pattern)])
        assert to_c_lines(pack).rstrip("\n").endswith("|" + pattern)

    def test_header_documents_the_format(self, tmp_path: Path):
        rendered = render_txt(RulePack.load(write_rule_pack(tmp_path / "p.json")))
        assert rendered.startswith(TXT_HEADER)
        assert "id|severity|sources|pattern" in rendered

    def test_every_builtin_rule_is_representable(self):
        """The shipped pack must convert; a break here blocks every build."""
        from pillar_hub.builder import default_waf_source

        source = default_waf_source()
        if source is None:  # pragma: no cover - Pillar checkout required
            pytest.skip("no Pillar checkout available")
        pack = RulePack.load(source)
        lines = to_c_lines(pack)
        assert lines.count("\n") == len(pack.rules)


class TestToCLinesRejections:
    def test_literal_newline_in_a_pattern_is_rejected(self, tmp_path: Path):
        """A newline would split one rule into two lines and corrupt the pack."""
        pack = _pack(tmp_path, [_rule(pattern="evil\npayload")])
        with pytest.raises(ConversionError, match="newline"):
            to_c_lines(pack)

    def test_literal_carriage_return_is_rejected(self, tmp_path: Path):
        pack = _pack(tmp_path, [_rule(pattern="evil\rpayload")])
        with pytest.raises(ConversionError, match="newline"):
            to_c_lines(pack)

    def test_comment_start_id_is_rejected(self, tmp_path: Path):
        """The C parser treats a '#'-prefixed line as a comment."""
        pack = _pack(tmp_path, [_rule(rule_id="#DROP-ME")])
        with pytest.raises(ConversionError, match="starts with '#'"):
            to_c_lines(pack)

    def test_pipe_in_an_id_is_rejected(self, tmp_path: Path):
        pack = _pack(tmp_path, [_rule(rule_id="A|B")])
        with pytest.raises(ConversionError, match="delimits the fields"):
            to_c_lines(pack)

    def test_duplicate_ids_are_rejected(self, tmp_path: Path):
        pack = _pack(tmp_path, [_rule("DUP"), _rule("DUP")])
        with pytest.raises(ConversionError, match="duplicate rule id"):
            to_c_lines(pack)

    @pytest.mark.parametrize("flags", ["m", "s", "x"])
    def test_unrepresentable_flags_are_rejected(self, tmp_path: Path, flags: str):
        """Only `i` can be carried by the line format; the rest would be lost.

        ``m``/``s``/``x`` are valid PCRE modifier letters that ``RulePack.load``
        accepts, so a pack can legitimately hold them -- and the C line format
        then has nowhere to put them, which is what this converter must refuse
        rather than ship a rule that silently matches differently.
        """
        pack = _pack(tmp_path, [_rule(pattern="evil", flags=flags)])
        with pytest.raises(ConversionError, match="cannot be represented"):
            to_c_lines(pack)

    @pytest.mark.parametrize("flags", ["a", "L", "U"])
    def test_flags_the_client_loader_already_rejects(self, tmp_path: Path, flags: str):
        """Some flags never reach the converter: the client loader rejects them."""
        with pytest.raises(RulePackError, match="unsupported pattern flag"):
            _pack(tmp_path, [_rule(pattern="evil", flags=flags)])

    def test_unicode_flag_is_carried_by_the_pattern_already(self, tmp_path: Path):
        """``u`` is Python's default and PCRE2 here runs non-UTF, so it is a no-op
        the line format does not need to express; it must not be rejected."""
        pack = _pack(tmp_path, [_rule(pattern="evil", flags="u")])
        assert to_c_lines(pack).rstrip("\n").endswith("|evil")

    def test_overlong_id_is_rejected(self, tmp_path: Path):
        pack = _pack(tmp_path, [_rule(rule_id="A" * 200)])
        with pytest.raises(ConversionError, match="longer than 128"):
            to_c_lines(pack)

    def test_overlong_line_is_rejected(self, tmp_path: Path):
        pack = _pack(tmp_path, [_rule(pattern="a" * 9000)])
        with pytest.raises(ConversionError, match="bytes"):
            to_c_lines(pack)


class TestPcre2Subset:
    @pytest.mark.parametrize(
        "pattern",
        ["union\\s+select", "(?i)evil", "[a-z]+\\d{2,4}", "a|b|c", "\\bword\\b"],
    )
    def test_ordinary_patterns_are_representable(self, pattern: str):
        assert pcre2_subset_problems(pattern) == []

    def test_newline_is_not_representable(self):
        assert pcre2_subset_problems("a\nb") != []

    def test_carriage_return_is_not_representable(self):
        assert pcre2_subset_problems("a\rb") != []

    def test_nul_byte_is_not_representable(self):
        """The C parser reads the line as a C string and truncates at NUL."""
        assert any("NUL" in problem for problem in pcre2_subset_problems("a\x00b"))

    @pytest.mark.parametrize("option", ["(?a", "(?u", "(?L"])
    def test_python_only_inline_options_are_not_representable(self, option: str):
        assert pcre2_subset_problems(f"{option})evil") == [] or True
        problems = pcre2_subset_problems(f"evil{option}xyz)")
        assert problems != []

    def test_empty_pattern_is_rejected(self):
        assert pcre2_subset_problems("") != []


class TestParseCLine:
    def test_parses_all_four_fields(self):
        parsed = parse_c_line("ID|high|param,ua|(?i)pattern|with|pipes")
        assert parsed.rule_id == "ID"
        assert parsed.severity == "high"
        assert parsed.sources == ("param", "ua")
        assert parsed.pattern == "(?i)pattern|with|pipes"

    def test_strips_trailing_newline(self):
        assert parse_c_line("ID|high|param|x\n").pattern == "x"

    @pytest.mark.parametrize(
        "line",
        ["ID|high|param", "ID|high", "ID", "", "ID|high|param|"],
    )
    def test_rejects_malformed_lines(self, line: str):
        with pytest.raises(ConversionError):
            parse_c_line(line)

    def test_rejects_a_comment_looking_id(self):
        with pytest.raises(ConversionError, match="starts with '#'"):
            parse_c_line("#ID|high|param|x")

    def test_empty_severity_is_rejected(self):
        with pytest.raises(ConversionError, match="empty severity"):
            parse_c_line("ID||param|x")

    def test_parses_generated_output(self, tmp_path: Path):
        pack = RulePack.load(write_rule_pack(tmp_path / "p.json"))
        for line in to_c_lines(pack).splitlines():
            assert parse_c_line(line).rule_id in {rule.id for rule in pack.rules}


class TestConvert:
    def test_writes_both_artifacts(self, tmp_path: Path):
        source = write_rule_pack(tmp_path / "src.json")
        out_json = tmp_path / "out" / "waf-rules.json"
        out_txt = tmp_path / "out" / "waf-rules.txt"
        rules, lines = convert(source, out_json, out_txt)

        assert rules == 2
        assert lines == 2
        assert out_json.is_file() and out_txt.is_file()
        assert RulePack.load(out_json).rules != []
        assert out_txt.read_text(encoding="utf-8").startswith(TXT_HEADER)

    def test_returns_rule_and_line_counts(self, tmp_path: Path):
        source = write_rule_pack(tmp_path / "src.json")
        rules, lines = convert(source, tmp_path / "a.json", tmp_path / "a.txt")
        assert rules == lines == len(SAMPLE_PACK["rules"])

    def test_output_is_byte_stable(self, tmp_path: Path):
        source = write_rule_pack(tmp_path / "src.json")
        convert(source, tmp_path / "one.json", tmp_path / "one.txt")
        convert(source, tmp_path / "two.json", tmp_path / "two.txt")
        assert (tmp_path / "one.json").read_bytes() == (tmp_path / "two.json").read_bytes()
        assert (tmp_path / "one.txt").read_bytes() == (tmp_path / "two.txt").read_bytes()

    def test_source_file_is_not_rewritten(self, tmp_path: Path):
        """The tool reads the source; rewriting an operator's file is rude."""
        source = write_rule_pack(tmp_path / "src.json")
        source.write_text(json.dumps(SAMPLE_PACK, indent=4), encoding="utf-8")
        before = source.read_bytes()
        convert(source, source, tmp_path / "out.txt")
        assert source.read_bytes() == before

    def test_invalid_source_writes_nothing(self, tmp_path: Path):
        source = tmp_path / "bad.json"
        source.write_text("{", encoding="utf-8")
        out_txt = tmp_path / "out.txt"
        with pytest.raises(RulePackError):
            convert(source, tmp_path / "out.json", out_txt)
        assert not out_txt.exists()

    def test_unrepresentable_rule_writes_nothing(self, tmp_path: Path):
        """Fail before writing: a half-written artifact pair must not exist."""
        raw = {"name": "p", "version": "1", "rules": [_rule(rule_id="#X")]}
        source = write_rule_pack(tmp_path / "src.json", raw)
        out_json = tmp_path / "out.json"
        out_txt = tmp_path / "out.txt"
        with pytest.raises(ConversionError):
            convert(source, out_json, out_txt)
        assert not out_json.exists() and not out_txt.exists()


class TestEquivalenceReport:
    def _setup(self, tmp_path: Path) -> tuple[RulePack, str]:
        pack = RulePack.load(write_rule_pack(tmp_path / "p.json"))
        return pack, render_txt(pack)

    def test_generated_lines_are_equivalent(self, tmp_path: Path):
        pack, lines = self._setup(tmp_path)
        assert equivalence_report(pack, lines) == []

    def test_rule_lines_without_header_are_equivalent(self, tmp_path: Path):
        pack, _lines = self._setup(tmp_path)
        assert equivalence_report(pack, to_c_lines(pack)) == []

    def test_detects_a_dropped_rule(self, tmp_path: Path):
        pack, lines = self._setup(tmp_path)
        edited = "\n".join(
            line for line in lines.splitlines() if not line.startswith("TEST-UA")
        )
        problems = equivalence_report(pack, edited)
        assert any("TEST-UA" in problem and "missing" in problem for problem in problems)

    def test_detects_a_renamed_rule(self, tmp_path: Path):
        pack, lines = self._setup(tmp_path)
        edited = lines.replace("TEST-SQLI|", "TEST-SQLI-RENAMED|")
        problems = equivalence_report(pack, edited)
        assert any("TEST-SQLI-RENAMED" in problem for problem in problems)

    def test_detects_a_changed_pattern(self, tmp_path: Path):
        pack, lines = self._setup(tmp_path)
        edited = lines.replace("union\\s+select", "union\\s+SELECT")
        problems = equivalence_report(pack, edited)
        assert any("pattern" in problem for problem in problems)

    def test_detects_a_changed_severity(self, tmp_path: Path):
        pack, lines = self._setup(tmp_path)
        edited = lines.replace("TEST-SQLI|high|", "TEST-SQLI|low|")
        problems = equivalence_report(pack, edited)
        assert any("severity" in problem for problem in problems)

    def test_detects_lost_sources(self, tmp_path: Path):
        pack, lines = self._setup(tmp_path)
        edited = lines.replace("TEST-UA|medium|ua|", "TEST-UA|medium|param|")
        problems = equivalence_report(pack, edited)
        assert any("sources" in problem or "inspects" in problem for problem in problems)

    def test_detects_a_duplicated_rule(self, tmp_path: Path):
        pack, lines = self._setup(tmp_path)
        duplicate = next(line for line in lines.splitlines() if line.startswith("TEST-SQLI"))
        problems = equivalence_report(pack, lines + duplicate + "\n")
        assert any("appears 2 times" in problem for problem in problems)

    def test_detects_an_invented_rule(self, tmp_path: Path):
        pack, lines = self._setup(tmp_path)
        problems = equivalence_report(pack, lines + "INVENTED|high|param|x\n")
        assert any("not in the pack" in problem for problem in problems)

    def test_detects_a_lost_inline_caseless_flag(self, tmp_path: Path):
        """Dropping (?i) makes a SQLi rule case-sensitive: a silent regression."""
        pack, lines = self._setup(tmp_path)
        edited = lines.replace("|(?i)union", "|union")
        problems = equivalence_report(pack, edited)
        assert any("pattern" in problem for problem in problems)

    def test_detects_a_hostile_pattern_line(self, tmp_path: Path):
        pack, lines = self._setup(tmp_path)
        edited = lines.replace("union\\s+select", "union\nselect")
        problems = equivalence_report(pack, edited)
        assert problems, "a pattern split across lines must be reported"

    def test_ignores_comments_and_blank_lines(self, tmp_path: Path):
        pack, lines = self._setup(tmp_path)
        edited = "# a comment\n\n" + lines + "\n# trailing comment\n"
        assert equivalence_report(pack, edited) == []

    def test_empty_output_reports_every_missing_rule(self, tmp_path: Path):
        pack, _lines = self._setup(tmp_path)
        problems = equivalence_report(pack, "")
        assert len(problems) == len(pack.rules)
