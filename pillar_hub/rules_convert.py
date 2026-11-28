"""Convert one WAF rule source into the JSON artifact and the C line format.

``Pillar/waf/rules/builtin.json`` is the single source of truth for the WAF
rules. The C extension (``waf/ext/pillar_waf.c``) does not read JSON: it reads a
line-oriented file, one rule per line::

    id|severity|sources|pattern

Two hand-maintained copies of the same rule set is exactly how a detection
silently disappears from one engine, so the ``.txt`` is **generated** from the
JSON and :func:`equivalence_report` mechanically proves the two artifacts
describe the same rules (spec §8, ``Pillar/AGENTS.md`` §8).

The format rules below are copied from ``pillar_parse_rule_line`` in the C
extension, not from its documentation:

* a line must be shorter than ``PILLAR_MAX_LINE`` (8192 bytes) and contain three
  ``|`` separators, with ``1 <= len(id) <= 128``, ``1 <= len(severity) <= 16``
  and a non-empty pattern that runs to the end of the line -- so a ``|``
  *inside* a pattern is legal and the pattern is never escaped or re-split;
* a line whose first non-blank character is ``#`` is a comment, so a rule id
  starting with ``#`` would be dropped without a word;
* the pattern is compiled with ``PCRE2_NEVER_UTF | PCRE2_NEVER_UCP`` and **no**
  external flags, so case-insensitivity has to be expressed inside the pattern
  as a leading ``(?i)``; the line format has nowhere else to put it;
* a pattern that does not compile is skipped fail-open at load time, which is
  why an unrepresentable pattern must be rejected here instead of reaching a
  customer as a silently disabled rule.

:func:`pcre2_subset_problems` is the honest, documented stand-in for a real
PCRE2 compile: this module has no PCRE2 binding and does not shell out to PHP
(``docs/CONTRACT.md`` §4 item 2). It rejects the constructs that Python's
:mod:`re` accepts but PCRE2 -- or the line format itself -- cannot represent.
Real PCRE2 compilation is covered by the repository's own PHP test suite
(``waf/ext/tests/*.phpt``).
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from pillar_common.bundle import BundleError
from pillar_hub._vendor.waf.rules import RulePack, RulePackError, WafRule

#: Comment block every generated ``.txt`` starts with. Static: a timestamp here
#: would make two builds of the same rules differ (spec §8).
TXT_HEADER: Final = (
    "# Pillar WAF rules - GENERATED from waf-rules.json, do not edit by hand.\n"
    "# Format read by waf/ext/pillar_waf.c::pillar_parse_rule_line:\n"
    "#   id|severity|sources|pattern\n"
    "#   sources: comma list of param, ua.  The pattern runs to end of line.\n"
    "#   Case-insensitive rules carry an inline (?i): the C extension compiles\n"
    "#   with PCRE2_NEVER_UTF | PCRE2_NEVER_UCP and no external flags.\n"
    "# Lines starting with '#' and blank lines are comments.\n"
)

#: ``pillar_parse_rule_line`` rejects a line of ``PILLAR_MAX_LINE`` bytes or more.
MAX_LINE_BYTES: Final = 8192
#: ``pillar_parse_rule_line`` rejects an id longer than this many bytes.
MAX_ID_LENGTH: Final = 128
#: ``pillar_parse_rule_line`` rejects a severity longer than this many bytes.
MAX_SEVERITY_LENGTH: Final = 16

#: Targets that map onto a C source. Rules without a derivable source are
#: inspected as ``param`` (the C side defaults to the same).
TARGET_SOURCES: Final[Mapping[str, str]] = {
    "GET": "param",
    "POST": "param",
    "COOKIE": "param",
    "UA": "ua",
}
#: Canonical source order, so the generated line is byte-stable.
SOURCE_ORDER: Final = ("param", "ua")

#: Inline flag group that expresses case-insensitivity inside the pattern.
INLINE_CASELESS: Final = "(?i)"

#: Python-only inline option groups: :mod:`re` accepts them, PCRE2 fails to
#: compile them, and the C extension would then skip the rule fail-open.
PYTHON_ONLY_INLINE_OPTIONS: Final = ("(?a", "(?u", "(?L")


class ConversionError(BundleError):
    """A rule cannot be represented in the C extension's line format.

    This is a *build* failure, not an internal one. The C extension skips a rule
    whose pattern will not compile, so a rule the line format cannot carry would
    silently stop being enforced at runtime. Raising here turns that silent
    failure into a refused snapshot.

    It subclasses :class:`pillar_common.bundle.BundleError` so a caller that
    catches the bundle-level error (the CLI, an operator's script) gets it too:
    the invariant is that an unrepresentable rule aborts the build and can never
    leave a half-built or rule-less snapshot behind.
    """


@dataclass(frozen=True)
class CLine:
    """One parsed line of the generated ``.txt`` artifact."""

    rule_id: str
    severity: str
    sources: tuple[str, ...]
    pattern: str


# --------------------------------------------------------------------------
# loading and serializing the JSON source
# --------------------------------------------------------------------------


def load_rule_source(path: Path) -> dict[str, object]:
    """Load and validate a JSON rule pack.

    The file must be the exact schema :meth:`pillar.waf.rules.RulePack.load`
    accepts, and that loader is what validates it -- including compiling every
    pattern with :mod:`re`. There is deliberately no second schema here: the
    hub ships the client's own format, so a rule the client would reject must
    fail on the hub first.

    Raises:
        RulePackError: unreadable file, invalid JSON, or a pack that
            ``RulePack.load`` rejects (bad schema, pattern that will not
            compile, unknown flag, ...).
    """
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RulePackError(f"cannot read rule source {path}: {exc}") from exc
    try:
        decoded = json.loads(text)
    except json.JSONDecodeError as exc:
        raise RulePackError(f"invalid JSON in rule source {path}: {exc}") from exc
    if not isinstance(decoded, dict):
        raise RulePackError(f"rule source {path} must be a JSON object")
    # Full schema validation (and every pattern compiled under `re`).
    RulePack.load(path)
    return decoded


def dumps_rule_source(raw: Mapping[str, object]) -> bytes:
    """Serialize a rule pack canonically: sorted keys, no whitespace, UTF-8.

    The snapshot's ``waf-rules.json`` is written through this function so the
    artifact is byte-stable across builds (spec §8) while staying exactly the
    schema ``RulePack.load`` accepts. Rule *order* is preserved: it is the
    author's order and it decides which rule matches first.
    """
    return (
        json.dumps(dict(raw), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        + "\n"
    ).encode("utf-8")


# --------------------------------------------------------------------------
# targets -> sources
# --------------------------------------------------------------------------


def derive_sources(targets: Iterable[str]) -> tuple[str, ...]:
    """Map a rule's JSON ``targets`` onto the C extension's source names.

    ``GET``/``POST``/``COOKIE`` all inspect request parameters, so they collapse
    onto ``param``; ``UA`` is inspected separately. A rule with no derivable
    source is matched against parameters, which is what the C parser defaults
    to when the field is empty -- returning ``()`` here would silently change
    which requests a rule sees.
    """
    wanted = {TARGET_SOURCES[target] for target in targets if target in TARGET_SOURCES}
    chosen = tuple(source for source in SOURCE_ORDER if source in wanted)
    return chosen or ("param",)


# --------------------------------------------------------------------------
# representability
# --------------------------------------------------------------------------


def pcre2_subset_problems(pattern: str) -> list[str]:
    """Return why *pattern* cannot be carried by the line format into PCRE2.

    This is a **syntax-subset** check, not a PCRE2 compile (see the module
    docstring): it rejects only constructs that are provably unrepresentable,
    so it cannot produce a false "this will not compile" for ordinary PCRE2
    syntax. An empty list means "nothing known to be broken".

    The one shape that can be a false positive is a *literal* ``(?a``/``(?u``/
    ``(?L`` sequence inside a character class; that is ambiguous enough that
    rejecting it is the safer trade.
    """
    problems: list[str] = []
    if not pattern:
        return ["pattern is empty"]
    if "\n" in pattern or "\r" in pattern:
        problems.append(
            "pattern contains a literal newline/carriage return, which the "
            "one-rule-per-line format cannot carry"
        )
    if "\x00" in pattern:
        problems.append(
            "pattern contains a NUL byte, which the C parser truncates at "
            "(it reads the line as a C string)"
        )
    for option in PYTHON_ONLY_INLINE_OPTIONS:
        if option in pattern:
            problems.append(
                f"pattern uses the Python-only inline option {option}...), which "
                "PCRE2 rejects; the C extension would skip the rule fail-open"
            )
    return problems


def _require_rule_id(rule_id: str) -> str:
    """Validate a rule id against the C parser's limits."""
    if not rule_id:
        raise ConversionError("rule id is empty")
    if len(rule_id.encode("utf-8")) > MAX_ID_LENGTH:
        raise ConversionError(
            f"rule id {rule_id!r} is longer than {MAX_ID_LENGTH} bytes; "
            "pillar_parse_rule_line rejects such a line"
        )
    if rule_id.startswith("#"):
        raise ConversionError(
            f"rule id {rule_id!r} starts with '#'; the C parser treats the line "
            "as a comment and silently drops the rule"
        )
    if "|" in rule_id:
        raise ConversionError(
            f"rule id {rule_id!r} contains '|', which delimits the fields"
        )
    if "\n" in rule_id or "\r" in rule_id:
        raise ConversionError(f"rule id {rule_id!r} contains a newline")
    if rule_id != rule_id.strip():
        raise ConversionError(
            f"rule id {rule_id!r} has leading/trailing whitespace, which the "
            "parser would keep as part of the id"
        )
    return rule_id


def _require_severity(severity: str) -> str:
    if len(severity.encode("utf-8")) > MAX_SEVERITY_LENGTH:
        raise ConversionError(
            f"severity {severity!r} is longer than {MAX_SEVERITY_LENGTH} bytes"
        )
    return severity


def _pattern_for(rule: WafRule) -> str:
    """The pattern exactly as it must appear in the generated line."""
    pattern = rule.pattern.pattern
    flags = rule.flags or ""
    unsupported = sorted({flag for flag in flags if flag not in {"i", "u"}})
    if unsupported:
        raise ConversionError(
            f"rule {rule.id!r}: flag(s) {''.join(unsupported)!r} cannot be "
            "represented in the C line format (only 'i' -- expressed inline as "
            "(?i) -- and 'u', which is already Python's default, are supported)"
        )
    problems = pcre2_subset_problems(pattern)
    if problems:
        raise ConversionError(f"rule {rule.id!r}: {'; '.join(problems)}")
    if "i" in flags and not pattern.startswith(INLINE_CASELESS):
        pattern = INLINE_CASELESS + pattern
    return pattern


# --------------------------------------------------------------------------
# rendering and parsing
# --------------------------------------------------------------------------


def to_c_lines(pack: RulePack) -> str:
    """Render the C-extension line format (CONTRACT §1.6).

    Returns only rule lines, each newline-terminated, in pack order. No header:
    callers that write a file use :func:`render_txt` so the artifact and the
    ``convert`` output cannot drift apart.

    Raises:
        ConversionError: duplicate rule id, or a rule that cannot be
            represented (literal newline in the pattern, comment-start id,
            unrepresentable flag, over-long line).
    """
    lines: list[str] = []
    seen: set[str] = set()
    for rule in pack.rules:
        rule_id = _require_rule_id(rule.id)
        if rule_id in seen:
            raise ConversionError(
                f"duplicate rule id {rule_id!r}: the C extension would load two "
                "rules with the same id and report ambiguous hits"
            )
        seen.add(rule_id)
        severity = _require_severity(rule.severity)
        sources = ",".join(derive_sources(rule.targets))
        pattern = _pattern_for(rule)
        line = f"{rule_id}|{severity}|{sources}|{pattern}"
        if len(line.encode("utf-8")) >= MAX_LINE_BYTES:
            raise ConversionError(
                f"rule {rule_id!r} renders a line of {len(line)} bytes; the C "
                f"parser rejects {MAX_LINE_BYTES} bytes or more"
            )
        lines.append(line)
    return "".join(f"{line}\n" for line in lines)


def render_txt(pack: RulePack) -> str:
    """The complete generated ``.txt`` artifact: header plus rule lines."""
    return TXT_HEADER + to_c_lines(pack)


def parse_c_line(line: str) -> CLine:
    """Parse one line the way ``pillar_parse_rule_line`` does.

    The parsing rules are the C ones, including the fields it silently accepts
    but that would change behaviour (a ``#``-prefixed id turns the whole line
    into a comment). Used by the QA gate to inspect the artifact that will be
    shipped, and by :func:`equivalence_report`.

    Raises:
        ConversionError: the line is not representable as a WAF rule.
    """
    text = line.rstrip("\r\n")
    if len(text.encode("utf-8")) >= MAX_LINE_BYTES:
        raise ConversionError(
            f"line is {len(text)} bytes; the C parser rejects {MAX_LINE_BYTES} or more"
        )
    fields = text.split("|", 3)
    if len(fields) != 4:
        raise ConversionError("line is not 'id|severity|sources|pattern'")
    rule_id, severity, sources_field, pattern = fields
    _require_rule_id(rule_id)
    if not severity:
        raise ConversionError(f"rule {rule_id!r} has an empty severity")
    _require_severity(severity)
    if not pattern:
        raise ConversionError(f"rule {rule_id!r} has an empty pattern")
    sources = tuple(token.strip() for token in sources_field.split(",") if token.strip())
    return CLine(rule_id=rule_id, severity=severity, sources=sources, pattern=pattern)


# --------------------------------------------------------------------------
# conversion and the equivalence proof
# --------------------------------------------------------------------------


def convert(source: Path, out_json: Path, out_txt: Path) -> tuple[int, int]:
    """Write both artifacts from one source and return ``(rules, lines)``.

    ``out_json`` is written canonically through :func:`dumps_rule_source` (it is
    the same pack, re-serialized deterministically). When ``out_json`` *is* the
    source path it is left untouched, so an operator's hand-formatted source is
    never rewritten by the tool that reads it.

    Returns:
        ``(rule_count, lines_written)``.
    """
    source = Path(source)
    out_json = Path(out_json)
    out_txt = Path(out_txt)

    raw = load_rule_source(source)
    pack = RulePack.load(source)
    rule_lines = to_c_lines(pack)
    artifact = TXT_HEADER + rule_lines

    if out_json.resolve() != source.resolve():
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_bytes(dumps_rule_source(raw))
    out_txt.parent.mkdir(parents=True, exist_ok=True)
    out_txt.write_bytes(artifact.encode("utf-8"))
    return len(pack.rules), rule_lines.count("\n")


def equivalence_report(pack: RulePack, lines: str) -> list[str]:
    """Prove the generated lines describe exactly the pack, rule for rule.

    Every rule id in the pack must appear **exactly once** in ``lines`` with its
    own severity and sources, and with a pattern that is the JSON pattern --
    optionally prefixed by the inline ``(?i)`` that expresses the JSON ``flags``
    ``i``. Anything else is a problem: a dropped rule, a renamed id, a changed
    pattern, a lost case-insensitivity flag, or an invented line.

    Returns:
        Human-readable problems; an empty list means the artifacts are
        equivalent. QA fails the build on anything non-empty.
    """
    problems: list[str] = []
    rules_by_id: dict[str, list[WafRule]] = {}
    for rule in pack.rules:
        rules_by_id.setdefault(rule.id, []).append(rule)

    seen: dict[str, int] = {}
    for number, line in enumerate(lines.splitlines(), start=1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        try:
            parsed = parse_c_line(line)
        except ConversionError as exc:
            problems.append(f"line {number}: {exc}")
            continue
        candidates = rules_by_id.get(parsed.rule_id)
        if not candidates:
            problems.append(
                f"line {number}: rule id {parsed.rule_id!r} is not in the pack "
                "(renamed, invented, or a stale artifact)"
            )
            continue
        seen[parsed.rule_id] = seen.get(parsed.rule_id, 0) + 1
        rule = candidates[0]
        if parsed.severity != rule.severity:
            problems.append(
                f"line {number}: rule {rule.id!r} has severity {parsed.severity!r}, "
                f"the pack says {rule.severity!r}"
            )
        expected_sources = derive_sources(rule.targets)
        if parsed.sources != expected_sources:
            problems.append(
                f"line {number}: rule {rule.id!r} inspects "
                f"{','.join(parsed.sources) or '<nothing>'}, the pack targets "
                f"{','.join(rule.targets)} require {','.join(expected_sources)}"
            )
        # A rule whose JSON pattern is itself unrepresentable is a *problem to
        # report*, not an exception: this function is the diagnostics pass, so
        # it must always finish and say what is wrong with the artifact.
        try:
            expected_pattern = _pattern_for(rule)
        except ConversionError as exc:
            problems.append(f"line {number}: rule {rule.id!r} is not representable: {exc}")
            continue
        if parsed.pattern != expected_pattern:
            problems.append(
                f"line {number}: pattern for {rule.id!r} is {parsed.pattern!r}, "
                f"expected {expected_pattern!r}"
            )

    for rule_id in sorted(seen):
        if seen[rule_id] > 1:
            problems.append(
                f"rule {rule_id!r} appears {seen[rule_id]} times in the generated "
                "lines; the C extension would load it more than once"
            )
    for rule_id in sorted(rules_by_id):
        if rule_id not in seen:
            problems.append(
                f"rule {rule_id!r} from the pack is missing from the generated lines"
            )
    return problems
