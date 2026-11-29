"""Select which files of a fetched source are eligible, and validate their paths.

Nothing in this module writes or rewrites rule *content* — HC-3 requires the
shipped bytes to be the source's bytes, so filtering is only ever "keep the file"
or "drop the file, with a reason".

Two filters run here:

1. **Path selection** — ``include``/``exclude`` globs from ``sources.toml``, with
   real globstar semantics (``**`` spans zero or more path segments, so
   ``**/*.yar`` matches ``a.yar`` as well as ``Commons/a.yar``). Python's
   :mod:`fnmatch` does *not* do this — it treats ``**`` as a literal ``*`` that
   cannot cross ``/`` — which silently under-selects real sources; that is why
   the conversion is written out rather than delegated.
2. **Known-uncompilable files** — rules that reference LOKI/THOR external
   variables compile only inside those scanners. They are dropped here by name,
   before the expensive compile pass, and the drop is reported.

Every path that survives is additionally validated: it must be a relative
POSIX path whose components are all non-empty and none of which is ``.`` or
``..``. A source cannot smuggle a path traversal or an absolute path into the
tarball through its file list.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from typing import Final

#: Rules that only compile with LOKI/THOR-defined external variables.
#:
#: These are real files in `Neo23x0/signature-base`. Shipping them would make the
#: client's compile bisect drop them anyway; dropping them here instead means the
#: build output states *why* they are absent.
EXT_VARS_FILES: Final = frozenset(
    {
        "gen_webshells_ext_vars.yar",
        "generic_anomalies.yar",
        "general_cloaking.yar",
        "thor_inverse_matches.yar",
        "yara_mixed_ext_vars.yar",
        "configured_vulns_ext_vars.yar",
    }
)

#: Suffixes a rule file may carry.
RULE_SUFFIXES: Final = (".yar", ".yara")


class PathRejected(ValueError):
    """A source file path is not safe to ship."""


@dataclass(frozen=True)
class Selection:
    """The outcome of filtering one source's file list.

    ``kept`` and ``dropped`` are ``(path, reason)`` pairs, sorted by path, so two
    runs over the same tree produce identical output.
    """

    kept: tuple[str, ...]
    dropped: tuple[tuple[str, str], ...]


def glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Translate a POSIX-style glob with ``**`` support into a regex.

    Semantics:

    * ``*`` matches any run of characters except ``/``;
    * ``?`` matches a single character except ``/``;
    * ``**`` as a complete path segment matches zero or more segments, so
      ``**/*.yar`` matches ``a.yar`` and ``x/y/a.yar``;
    * ``[abc]`` / ``[!abc]`` character classes are passed through;
    * everything else is literal.
    """
    out: list[str] = ["^"]
    index = 0
    length = len(pattern)
    while index < length:
        char = pattern[index]
        if char == "*":
            if pattern.startswith("**", index):
                index += 2
                # A "**/" segment may consume zero directories, so the slash that
                # follows it is optional as well.
                if pattern.startswith("/", index):
                    index += 1
                    out.append("(?:.*/)?")
                else:
                    out.append(".*")
                continue
            out.append("[^/]*")
            index += 1
            continue
        if char == "?":
            out.append("[^/]")
            index += 1
            continue
        if char == "[":
            end = pattern.find("]", index + 1)
            if end == -1:
                out.append(re.escape(char))
                index += 1
                continue
            body = pattern[index + 1 : end]
            if body.startswith("!"):
                body = "^" + body[1:]
            out.append("[" + body + "]")
            index = end + 1
            continue
        out.append(re.escape(char))
        index += 1
    out.append("$")
    return re.compile("".join(out))


def matches_any(path: str, patterns: tuple[str, ...] | list[str]) -> bool:
    """Whether ``path`` matches any of the glob ``patterns``."""
    return any(glob_to_regex(pattern).match(path) for pattern in patterns)


def validate_relative_path(path: str) -> str:
    """Return ``path`` normalised, or raise :class:`PathRejected`.

    The rules are the ones the tar writer and the client's extractor both rely
    on: a relative POSIX path, no empty/``.``/``..`` component, no leading
    slash, no backslash, no drive letter, and no NUL.
    """
    if not path:
        raise PathRejected("empty path")
    if "\x00" in path:
        raise PathRejected("path contains a NUL byte")
    if "\\" in path:
        raise PathRejected("path contains a backslash")
    if path.startswith("/"):
        raise PathRejected("path is absolute")
    if re.match(r"^[A-Za-z]:", path):
        raise PathRejected("path starts with a drive letter")

    # HC-2: strip a leading "./", collapse duplicate slashes, and reject any
    # empty/"."/".." component. ``normpath`` does the collapsing, but it also
    # silently resolves ".." segments, so the components are checked on the
    # *original* string first -- "a/../b.yar" must be refused, not normalised.
    stripped = path[2:] if path.startswith("./") else path
    components = stripped.split("/")
    if any(component in {"", ".", ".."} for component in components):
        raise PathRejected("path has an empty, '.' or '..' component")

    normalised = posixpath.normpath(stripped)
    if normalised != stripped:
        raise PathRejected("path is not in normal form (duplicate or leading slashes)")
    return normalised


#: Meta fields that can carry a rule's licence.
LICENSE_META_FIELDS: Final = ("license", "license_url", "licence")

#: Values that assert nothing about the licence.
LICENSE_NULL_VALUES: Final = frozenset({"", "n/a", "na", "none", "unknown", "-", "null"})

#: Licence identifiers we will actually redistribute. The spec says a rule whose
#: licence metadata is missing **or unclear** must be excluded, and "there is
#: some text in a `license` field" is not the same as "this may be
#: redistributed": YARA Forge packs routinely put a *source URL* there (e.g.
#: ``https://github.com/ditekshen/detection/blob/<sha>/LICENSE``), which names
#: where the rule came from, not what it may be used for. Measured on the
#: 20261122 core pack: 103 of 103 rules carried a URL, and essentially none
#: carried an actual licence identifier.
#:
#: Matching is done on a normalised form (lowercased, non-alphanumerics folded to
#: ``-``), so ``Apache-2.0``, ``apache 2.0`` and ``Apache License 2.0`` all hit.
#: Anything not on this list is treated as "not clearly permitted" and dropped;
#: adding a licence is then a deliberate one-line change here, which is exactly
#: the review point this list exists to satisfy.
LICENSE_ALLOWLIST: Final = frozenset(
    {
        # Permissive / attribution. Keys are the output of :func:`normalise_license`
        # (``2.0`` folds to ``2``), so a new licence is added in that spelling.
        "apache-2",
        "apache-1-1",
        "mit",
        "mit-0",
        "bsd-2-clause",
        "bsd-3-clause",
        "bsd",
        "isc",
        "unlicense",
        "cc0-1",
        "wtfpl",
        "zlib",
        # The detection-rule licences these sources actually use.
        "drl-1-1",
        "drl-1",
        "drl",
        "drl-1-1-or-later",
        # Copyleft: redistributable, but the bundle NOTICE records it and the
        # human licensing review must still sign it off.
        "gpl-2",
        "gpl-2-or-later",
        "gpl-3",
        "gpl-3-or-later",
        "lgpl-2-1",
        "lgpl-2-1-or-later",
        "lgpl-3",
        "lgpl-3-or-later",
        "agpl-3",
        "cc-by-4",
    }
)

#: A licence value that names a *place* rather than a licence.
_URL_LIKE: Final = re.compile(r"^(?:[a-z][a-z0-9+.-]*://|www\.)", re.IGNORECASE)


def normalise_license(value: str) -> str:
    """Fold a licence string to the form :data:`LICENSE_ALLOWLIST` is keyed by.

    Lowercases and collapses any run of non-alphanumeric characters to a single
    ``-``, so ``Apache License 2.0``, ``apache_2.0`` and ``APACHE-2.0`` agree.
    Spelling noise is stripped first because the same licence is written many
    ways in the wild: ``License``/``Licence`` disappears, and ``v2``/``v3``/``2``
    become a plain version suffix so ``GPLv2``, ``GPL v2``, ``GPL-2.0`` and
    ``GPL-2.0-or-later`` normalise into the allowlist's spelling.
    """
    text = value.strip().lower()
    # "or later"/"+" are meaningful: keep them, standardised.
    text = text.replace("+", " or later ")
    # Drop the word "license"/"licence": it is never part of an identifier we key on.
    text = re.sub(r"\b(?:license|licence)\b", " ", text)
    # "gplv2" / "gpl v2" / "gpl-v3" -> "gpl 2" / "gpl 3" so the version becomes a
    # separate token and the `-2` / `-3` suffix lines up. The `v` may be glued to
    # the family name (``GPLv2``) or separated (``GPL v3``).
    text = re.sub(r"(?<=[a-z])[-\s]?v(?=\d)", " ", text)
    text = re.sub(r"\bversion\b", " ", text)
    # "2.0" and "2" are the same version for our purposes.
    text = re.sub(r"(\d)\.0\b", r"\1", text)
    return re.sub(r"[^a-z0-9]+", "-", text).strip("-")


def license_is_redistributable(value: str | None) -> bool:
    """Whether *value* names a licence on the allowlist.

    ``None`` (nothing declared) is never redistributable. A source URL is not a
    licence and is refused even though it is not empty — that distinction is the
    whole point of this function.
    """
    if value is None:
        return False
    text = value.strip()
    if not text or text.lower() in LICENSE_NULL_VALUES:
        return False
    if _URL_LIKE.match(text):
        return False
    normalised = normalise_license(text)
    if normalised in LICENSE_ALLOWLIST:
        return True
    # A composite like "GPL-3.0-or-later OR MIT" passes if any alternative does.
    parts = re.split(r"(?:\s+or\s+|\s*/\s*|\s*\|\s*)", text, flags=re.IGNORECASE)
    if len(parts) > 1:
        return any(
            normalise_license(part) in LICENSE_ALLOWLIST for part in parts if part.strip()
        )
    return False



#: Characters after which a ``/`` starts a regex literal rather than division.
#: In YARA a regex always begins an expression, so the preceding significant
#: character is one of these (or the text starts with ``/``).
_REGEX_OPENERS: Final = frozenset("=(,[{!&|~<>:+-*/%?;")


def _rule_block_end(text: str, start: int) -> int:
    """Return the index just past the ``rule`` block beginning at ``start``.

    Brace counting has to ignore braces that appear **inside strings, regex
    literals and comments**, or the count never returns to zero: a rule whose
    ``strings`` section holds ``$a = "{"`` would otherwise consume the rest of
    the pack. That is not hypothetical — it silently reduced 5,078 YARA Forge
    rules to 176 during this phase's first live collect.

    YARA has four lexical contexts to track here:

    * double-quoted text strings (with backslash escapes);
    * **``/.../`` regex literals** (also escape-aware). This one was missing and
      it silently swallowed rules: a regex containing a `"` — e.g.
      ``/href="[^"]+"/``, which is routine in webshell rules — flipped the
      scanner into a string state, so the real strings section never closed the
      block, and the following rule(s) were lost with no error. Verified by
      reproducing it: a valid 3-rule pack split into 2.
    * ``//`` line comments and ``/* */`` block comments.

    A `/` only *opens* a regex where YARA's grammar allows an expression to
    begin — after ``=``, ``(``, ``,``, ``[``, ``{`` or a blank/dot — not in the
    middle of a token like ``a/b``. Tracking that precisely is unnecessary here
    because the only failure mode that matters is a *mis-detected* regex, and
    the state that follows a `/` is entered only on a character that cannot
    continue an identifier. ``\\.`` escapes are honoured so ``/\\./`` cannot end
    the literal early.

    Args:
        text: The whole rule source.
        start: Index of the ``r`` in the ``rule`` keyword that opens the block.

    Returns:
        The index one past the block's closing brace, or ``len(text)`` if the text
        ends first (a truncated file), which the compile check then rejects.
    """
    depth = 0
    index = start
    length = len(text)
    in_string = False
    in_regex = False
    in_char_class = False
    in_line_comment = False
    in_block_comment = False
    escaped = False
    opened = False

    while index < length:
        char = text[index]
        nxt = text[index + 1] if index + 1 < length else ""

        if in_line_comment:
            if char in "\r\n":
                in_line_comment = False
            index += 1
            continue
        if in_block_comment:
            if char == "*" and nxt == "/":
                in_block_comment = False
                index += 2
                continue
            index += 1
            continue
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            index += 1
            continue
        if in_regex:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == "[":
                in_char_class = True
            elif char == "]" and in_char_class:
                in_char_class = False
            elif char == "/" and not in_char_class:
                in_regex = False
            index += 1
            continue

        # Not in a string, regex or comment: these open a context.
        if char == '"':
            in_string = True
            index += 1
            continue
        if char == "/" and nxt == "/":
            in_line_comment = True
            index += 2
            continue
        if char == "/" and nxt == "*":
            in_block_comment = True
            index += 2
            continue
        if char == "/":
            # Only inside a rule body, and only where an expression can start.
            if opened and _regex_begins_at(text, index):
                in_regex = True
                in_char_class = False
                index += 1
                continue
        if char == "{":
            depth += 1
            opened = True
        elif char == "}":
            depth -= 1
            if opened and depth <= 0:
                return index + 1
        index += 1

    return length


def _regex_begins_at(text: str, index: int) -> bool:
    """Whether a ``/`` at *index* opens a YARA regex literal.

    Walks back over whitespace to the previous significant character: a regex
    follows an operator, a bracket, a comma or a semicolon. If there is no
    previous character (the text starts with ``/``), it opens one.

    This keeps ``a/b`` and ``\\/`` from being mistaken for a regex opener, while
    accepting every real YARA spelling (``= /x/``, ``( /x/``, ``, /x/``).
    """
    back = index - 1
    while back >= 0 and text[back] in " \t\r\n":
        back -= 1
    if back < 0:
        return True
    return text[back] in _REGEX_OPENERS



def rule_license(rule_text: str) -> str | None:
    """Return a rule's declared licence, or ``None`` when it declares none clearly.

    YARA Forge rules carry the licence in their own ``meta`` block, and the values
    vary wildly (an SPDX id, a URL, or a full sentence). This reads the first
    ``license``/``license_url``/``licence`` meta entry and treats an empty or
    "N/A" value as "not declared" — which is the condition the spec says must
    exclude the rule ("Jika metadata lisensi hilang atau tidak jelas, kecualikan").

    Args:
        rule_text: One complete rule, as produced by
            :func:`split_combined_rule_file`.

    Returns:
        The licence string, or ``None`` when none is clearly stated.
    """
    for field_name in LICENSE_META_FIELDS:
        # ``(?<![A-Za-z0-9_])`` stops ``license_url`` matching the ``license``
        # pattern. The value may sit anywhere: YARA Forge writes multi-line
        # meta blocks, while a hand-written or split rule often puts the meta on
        # the same line as the rule, and both are valid YARA.
        pattern = re.compile(
            r"(?<![A-Za-z0-9_])"
            + re.escape(field_name)
            + r'\s*=\s*"([^"]*)"'
        )
        for match in pattern.finditer(rule_text):
            value = match.group(1).strip()
            if value.lower() not in LICENSE_NULL_VALUES:
                return value
    return None


def split_combined_rule_file(
    text: str, *, filter_pattern: str
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """Split a combined rule pack into one ``(rule_name, source_text)`` per rule.

    YARA Forge ships **one** file carrying thousands of rules, so per-rule licence
    and per-rule filtering both require splitting the text. The split is textual
    and conservative:

    * a rule starts at a line beginning ``rule NAME`` (optionally ``private``),
      ``global`` or ``private global``;
    * a rule ends at the brace balance returning to zero;
    * **any** ``import`` statement is copied in front of every emitted rule, since
      a rule using ``pe.*``/``hash.*``/``dotnet.*`` cannot compile without it;
    * a bare ``include`` at top level is copied in front of every emitted rule too
      — dropping it would silently break the dependency, so the rule is emitted
      with its include and the *compile check* rejects it with the compiler's own
      reason (H0 C6: drop it and report it, never rewrite it);
    * a rule whose ``meta`` states no clear licence is dropped here, because the
      spec makes a clear licence a condition of shipping (Langkah 3).

    Args:
        text: The combined pack.
        filter_pattern: A regex; a rule is kept only when it matches the rule's
            own text (name, meta and body).

    Returns:
        ``(kept, dropped)`` where each item is ``(rule_name, text_or_reason)``.
        ``dropped`` reasons name the concrete cause, so the report can explain a
        missing rule without re-reading the pack.
    """
    lines = text.splitlines(keepends=True)
    imports: list[str] = []
    includes: list[str] = []
    kept: list[tuple[str, str]] = []
    dropped: list[tuple[str, str]] = []
    pattern = re.compile(filter_pattern, re.IGNORECASE) if filter_pattern else None

    rule_start = re.compile(
        r"(?:(?:private|global)\s+)*(?:private\s+global\s+)?rule\s+"
        r"([A-Za-z_][A-Za-z0-9_]*)"
    )
    import_line = re.compile(r"^\s*import\s+\"")
    include_line = re.compile(r"^\s*include\s+\"")

    # Character offsets, not lines: a rule block may contain braces inside strings
    # and comments, so its extent must be found by a real scan (see _rule_block_end).
    offsets: list[int] = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))

    index = 0
    while index < len(lines):
        line = lines[index]
        if import_line.match(line):
            imports.append(line if line.endswith("\n") else line + "\n")
            index += 1
            continue
        if include_line.match(line):
            includes.append(line if line.endswith("\n") else line + "\n")
            index += 1
            continue

        match = rule_start.match(line)
        if not match:
            index += 1
            continue

        name = match.group(1)
        start = offsets[index]
        end = _rule_block_end(text, start + line.index("rule"))
        rule_text = text[start:end]

        # ``private`` and ``global`` only mean something inside the compilation
        # unit they were written in. Split into its own file, a ``private`` rule
        # becomes a normal rule (so it starts *reporting* matches nobody asked
        # for), and a ``global`` rule stops gating the rules beside it while it
        # now gates every rule in the whole pack. Neither transformation is safe,
        # so they are dropped and reported rather than shipped with changed
        # semantics. Cross-rule references have the same problem: a rule that
        # calls a sibling by name cannot compile alone, and is caught by the
        # compile check with the compiler's own "undefined identifier".
        declaration = line[: line.index("rule")].strip()
        if re.search(r"(?i)\b(?:private|global)\b", declaration):
            dropped.append(
                (
                    name,
                    "rule is declared private/global, which cannot preserve its meaning "
                    "when split into its own file; excluded",
                )
            )
            index = _advance_to(lines, offsets, index, end)
            continue

        # Advance to the line that starts at or after ``end``.
        index = _advance_to(lines, offsets, index, end)

        if "{" not in rule_text:  # pragma: no cover - malformed pack
            dropped.append((name, "rule block has no body"))
            continue
        if pattern is not None and not pattern.search(rule_text):
            dropped.append((name, "matched the source filter neither by name nor content"))
            continue
        declared_license = rule_license(rule_text)
        if declared_license is None:
            dropped.append((name, "rule declares no clear licence in its meta; excluded per spec"))
            continue
        # "A licence is named" is not "this may be redistributed". YARA Forge put a
        # source URL in the field for all 103 rules of the 20261122 core pack, so
        # requiring only non-empty text would ship rules whose licence nobody
        # actually established.
        if not license_is_redistributable(declared_license):
            dropped.append(
                (
                    name,
                    f"licence {declared_license!r} is not on the redistributable allowlist "
                    "(a source URL or unlisted licence is not a grant); excluded per spec",
                )
            )
            continue
        kept.append((name, "".join(imports) + "".join(includes) + rule_text))

    return kept, dropped


def _advance_to(lines: list[str], offsets: list[int], index: int, end: int) -> int:
    """Return the first line index whose offset is at or past *end*.

    The splitter walks lines but consumes rules by character offset (a block may
    span braces inside strings), so after finding a block's end the line cursor
    must be moved past it explicitly.
    """
    cursor = index + 1
    while cursor < len(lines) and offsets[cursor] < end:
        cursor += 1
    return cursor


def select(files: list[str], include: tuple[str, ...], exclude: tuple[str, ...]) -> Selection:
    """Filter ``files`` by glob and by the known-uncompilable list.

    Args:
        files: Relative POSIX paths from the fetched tree.
        include: Globs a file must match to be kept.
        exclude: Globs that drop a matching file.

    Returns:
        A :class:`Selection` with sorted ``kept`` paths and sorted
        ``(path, reason)`` drops.

    Raises:
        PathRejected: a path in ``kept`` is unsafe. Reported rather than skipped:
            a hostile path in a source is a security event, not a data quirk.
    """
    kept: list[str] = []
    dropped: dict[str, str] = {}

    for path in sorted(files):
        if not path.lower().endswith(RULE_SUFFIXES):
            dropped[path] = "not a .yar/.yara file"
            continue
        try:
            validate_relative_path(path)
        except PathRejected as exc:
            raise PathRejected(f"{path}: {exc}") from exc
        if matches_any(path, exclude):
            dropped[path] = "matched an exclude glob"
            continue
        if not matches_any(path, include):
            dropped[path] = "matched no include glob"
            continue
        if posixpath.basename(path) in EXT_VARS_FILES:
            dropped[path] = (
                "references LOKI/THOR external variables; will not compile standalone"
            )
            continue
        kept.append(path)

    return Selection(kept=tuple(sorted(kept)), dropped=tuple(sorted(dropped.items())))


__all__ = [
    "EXT_VARS_FILES",
    "LICENSE_META_FIELDS",
    "LICENSE_NULL_VALUES",
    "RULE_SUFFIXES",
    "PathRejected",
    "Selection",
    "glob_to_regex",
    "matches_any",
    "rule_license",
    "select",
    "split_combined_rule_file",
    "validate_relative_path",
]
