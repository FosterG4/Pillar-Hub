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


def _rule_block_end(text: str, start: int) -> int:
    """Return the index just past the ``rule`` block beginning at ``start``.

    Brace counting has to ignore braces that appear **inside strings and
    comments**, or the count never returns to zero: a rule whose ``strings``
    section holds ``$a = "{"`` would otherwise consume the rest of the pack. That
    is not hypothetical — it silently reduced 5,078 YARA Forge rules to 176 during
    this phase's first live collect.

    YARA has three lexical contexts to track here: double-quoted strings (with
    backslash escapes), ``//`` line comments and ``/* */`` block comments.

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

        # Not in a string or comment: these open a context.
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
        if char == "{":
            depth += 1
            opened = True
        elif char == "}":
            depth -= 1
            if opened and depth <= 0:
                return index + 1
        index += 1

    return length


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
        # Advance to the line that starts at or after ``end``.
        cursor = index + 1
        while cursor < len(lines) and offsets[cursor] < end:
            cursor += 1
        index = cursor

        if "{" not in rule_text:  # pragma: no cover - malformed pack
            dropped.append((name, "rule block has no body"))
            continue
        if pattern is not None and not pattern.search(rule_text):
            dropped.append((name, "matched the source filter neither by name nor content"))
            continue
        if rule_license(rule_text) is None:
            dropped.append((name, "rule declares no clear licence in its meta; excluded per spec"))
            continue
        kept.append((name, "".join(imports) + "".join(includes) + rule_text))

    return kept, dropped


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
