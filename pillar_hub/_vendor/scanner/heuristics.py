"""Behavior heuristics: content-based detection without signatures.

Flags common malware patterns in PHP, JavaScript/HTML, Apache/php-fpm
configuration (``.htaccess``, ``.user.ini``), shell scripts and crontab files.

Why every hit carries two labels
--------------------------------
``severity`` drives the verdict: the scan pipeline maps a ``high`` hit to
``Verdict.MALICIOUS`` and in active mode that means quarantine.  ``high`` is
therefore reserved for constructs that have no legitimate use on a hosting
server (``eval($_POST[...])``, an ``auto_prepend_file`` hijack, a hidden
iframe pointing at an unknown host, ...).  Anything a normal site legitimately
ships -- analytics iframes, domain-migration rewrite rules, backup scripts --
is at most ``medium``.  ``tests/corpus/`` pins that calibration down: it scans
30+ real-world benign snippets and requires zero ``high`` hits.

``kind`` says what *sort* of finding it is so policy and remediation can react
differently:

* :data:`KIND_INJECTION` (the default) -- an injected block; safe to excise.
* :data:`KIND_CONFIG` -- a configuration change such as an external
  ``RewriteRule`` that may be a domain migration; alert an operator, do not
  auto-clean.
* :data:`KIND_BEHAVIOR` -- suspicious behaviour that cannot be excised
  line-by-line (e.g. a crontab entry running from a web-writable path).

Allowlisting
------------
:class:`HeuristicAllowlist` is the hash-pinned "mark as safe" hook the policy
layer consults before quarantining.  An entry matches one account, one path
(fnmatch pattern allowed) and one exact sha256, so a file that changes stops
being allowed.  It is deliberately not wired into the pipeline or the CLI
here; callers pass it to :func:`scan_file` (or call ``allows``/``apply``
themselves) once the owning layer decides how to persist it.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pillar_hub._vendor.logging_setup import get_logger

log = get_logger(__name__)

# --- hit categories -------------------------------------------------------

#: An injected block that a cleaner may excise.
KIND_INJECTION = "injection"
#: A configuration change that may be legitimate: alert, never auto-clean.
KIND_CONFIG = "config_rewrite"
#: Suspicious behaviour that is not a cleanable text block.
KIND_BEHAVIOR = "behavior"

KINDS: frozenset[str] = frozenset({KIND_INJECTION, KIND_CONFIG, KIND_BEHAVIOR})


@dataclass
class HeuristicHit:
    """One matched heuristic rule.

    Attributes:
        rule_id: Stable identifier of the rule that matched.
        description: Human-readable explanation for logs and findings.
        severity: ``low`` | ``medium`` | ``high``; ``high`` drives MALICIOUS.
        kind: One of :data:`KINDS`; defaults to :data:`KIND_INJECTION` so
            existing constructors keep working.
    """

    rule_id: str
    description: str
    severity: str  # low | medium | high
    kind: str = KIND_INJECTION


@dataclass
class HeuristicReport:
    """All heuristic hits for one file, plus the hits an allowlist suppressed."""

    hits: list[HeuristicHit] = field(default_factory=list)
    suppressed: list[HeuristicHit] = field(default_factory=list)

    @property
    def max_severity(self) -> str:
        order = {"low": 0, "medium": 1, "high": 2}
        return max((h.severity for h in self.hits), key=lambda s: order[s], default="low")

    @property
    def high_hits(self) -> list[HeuristicHit]:
        """Hits the pipeline maps to ``Verdict.MALICIOUS``."""
        return [hit for hit in self.hits if hit.severity == "high"]

    @property
    def malicious(self) -> bool:
        """True when at least one *active* hit is ``high``."""
        return bool(self.high_hits)

    @property
    def kinds(self) -> set[str]:
        return {hit.kind for hit in self.hits}


# --- rule tables ----------------------------------------------------------
#
# Every table is a list of 4-tuples ``(rule_id, description, severity,
# pattern)``.  ``pillar.remediation.cleaner`` unpacks the PHP/JS/htaccess
# tables directly, so the tuple shape is part of the internal contract.
Rule = tuple[str, str, str, re.Pattern[str]]


#: Function names whose *execution* is worth obfuscating by splitting the
#: literal.  Decoder names are deliberately absent: ``'base64' . '_decode'``
#: appears in legitimate code often enough that pinning it as ``high`` would
#: recreate the false-positive problem this module exists to fix.
_CONCAT_FUNCTION_NAMES: tuple[str, ...] = (
    "system",
    "exec",
    "shell_exec",
    "passthru",
    "popen",
    "proc_open",
    "pcntl_exec",
    "eval",
    "assert",
    "create_function",
    "call_user_func",
)


def _concat_function_pattern(names: tuple[str, ...]) -> re.Pattern[str]:
    """Match a dangerous function name split across two string literals.

    ``"sys"."tem"`` is the classic way to hide a call from name-based
    signatures: each half is harmless, the concatenation is ``system``.  The
    pattern is generated so it matches exactly those splits, which keeps the
    cleaner from excising ordinary string concatenation such as
    ``'wp' . '_content'``.
    """
    alternatives: list[str] = []
    for name in names:
        for split in range(1, len(name)):
            head, tail = name[:split], name[split:]
            alternatives.append(
                rf"""['\"]{re.escape(head)}['\"]\s*\.\s*['\"]{re.escape(tail)}['\"]"""
            )
    return re.compile(r"(?:" + "|".join(alternatives) + r")", re.IGNORECASE)


_PHP_CONCAT_FUNC = _concat_function_pattern(_CONCAT_FUNCTION_NAMES)

_PHP_RULES: list[Rule] = [
    (
        "PHP_EVAL_CHAIN",
        "eval() over nested decode/gzip chains (classic webshell obfuscation)",
        "high",
        re.compile(r"eval\s*\(\s*(gzinflate|gzuncompress|base64_decode|str_rot13|rawurldecode)\s*\("),
    ),
    (
        "PHP_ASSERT_EVAL",
        "assert() used as eval() substitute",
        "high",
        re.compile(r"\bassert\s*\(\s*(base64_decode|gzinflate|\$_(?:GET|POST|REQUEST|COOKIE))"),
    ),
    (
        "PHP_PREG_E",
        "preg_replace with /e modifier (code execution)",
        "high",
        re.compile(r"preg_replace\s*\(\s*['\"][^'\"]*/e['\"]"),
    ),
    (
        "PHP_EVAL_REQUEST",
        "eval() over request input (remote code execution)",
        "high",
        re.compile(r"\beval\s*\(\s*@?\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b"),
    ),
    (
        "PHP_EVAL_VAR",
        "eval() over a variable (obfuscation risk)",
        "medium",
        re.compile(r"\beval\s*\(\s*\$(?!_)"),
    ),
    (
        "PHP_SHELL_EXEC",
        "shell execution combined with request input",
        "high",
        re.compile(
            r"\b(?:shell_exec|system|passthru|exec|popen|proc_open|pcntl_exec)"
            r"\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)"
        ),
    ),
    (
        "PHP_BACKTICK_EXEC",
        "backtick shell execution over request input",
        "high",
        re.compile(r"`[^`\n]{0,160}\$_(?:GET|POST|REQUEST|COOKIE)"),
    ),
    (
        "PHP_CREATE_FUNCTION_REQUEST",
        "create_function() over request input (eval by another name)",
        "high",
        re.compile(r"\bcreate_function\s*\([^)]{0,200}\$_(?:GET|POST|REQUEST|COOKIE)"),
    ),
    (
        "PHP_CONCAT_FUNC",
        "dangerous function name assembled from string literals (call obfuscation)",
        "high",
        _PHP_CONCAT_FUNC,
    ),
    (
        "PHP_STRING_FUNC",
        "dangerous function invoked through a quoted string (call obfuscation)",
        "high",
        re.compile(
            r"""['"](?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec"""
            r"""|eval|assert|create_function)['"]\s*\(""",
            re.IGNORECASE,
        ),
    ),
    (
        "PHP_REMOTE_INCL",
        "remote file inclusion pattern",
        "high",
        re.compile(r"\b(?:include|require)(?:_once)?\s*\(?\s*['\"](?:https?|ftp|data|php)://"),
    ),
    (
        "PHP_INCLUDE_REQUEST",
        "include/require over request input (local file inclusion)",
        "high",
        re.compile(r"\b(?:include|require)(?:_once)?\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE)"),
    ),
    (
        "PHP_VAR_FUNC",
        "variable function invocation with request input",
        "medium",
        re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\("),
    ),
    (
        "PHP_LONG_HEX",
        "very long hex string (likely packed payload)",
        "medium",
        re.compile(r"['\"][0-9a-fA-F]{512,}['\"]"),
    ),
    (
        "PHP_GZWRITE_SELF",
        "self-writing gz-encoded payload (dropper behavior)",
        "medium",
        re.compile(r"file_put_contents\s*\([^)]*base64_decode"),
    ),
]

#: Hosts that legitimately embed hidden iframes/pixels.  Analytics, ads and
#: consent tooling all ship exactly the ``height="0" width="0"`` pattern, so a
#: hidden iframe is only suspicious when it points somewhere else.
BENIGN_IFRAME_HOSTS: tuple[str, ...] = (
    "adnxs.com",
    "amazon-adsystem.com",
    "amplitude.com",
    "bing.com",
    "clarity.ms",
    "cloudflareinsights.com",
    "connect.facebook.net",
    "criteo.com",
    "criteo.net",
    "doubleclick.net",
    "drift.com",
    "facebook.com",
    "facebook.net",
    "fullstory.com",
    "google.com",
    "google-analytics.com",
    "googleadservices.com",
    "googlesyndication.com",
    "googletagmanager.com",
    "googletagservices.com",
    "hcaptcha.com",
    "heapanalytics.com",
    "hotjar.com",
    "hotjar.io",
    "hs-scripts.com",
    "hsforms.net",
    "hubspot.com",
    "intercom.io",
    "intercomcdn.com",
    "licdn.com",
    "linkedin.com",
    "loom.com",
    "matomo.cloud",
    "mixpanel.com",
    "newrelic.com",
    "nr-data.net",
    "openstreetmap.org",
    "outbrain.com",
    "paypal.com",
    "pinterest.com",
    "quantserve.com",
    "sc-static.net",
    "scorecardresearch.com",
    "segment.com",
    "segment.io",
    "spotify.com",
    "statcounter.com",
    "stripe.com",
    "taboola.com",
    "tiktok.com",
    "twitter.com",
    "typeform.com",
    "vimeo.com",
    "wistia.com",
    "wistia.net",
    "x.com",
    "yandex.ru",
    "youtube-nocookie.com",
    "youtube.com",
    "zendesk.com",
)

_IFRAME_HOST_ALTERNATION = "|".join(
    re.escape(host) for host in sorted(BENIGN_IFRAME_HOSTS, key=len, reverse=True)
)

_JS_HIDDEN_IFRAME = re.compile(
    # the tag itself
    r"<iframe\b"
    # hidden: zero width/height, or display:none
    r"(?=[^>]*(?:\b(?:width|height)\s*=\s*['\"]?0(?:px|em|rem)?\b"
    r"|style\s*=\s*['\"][^'\"]*display\s*:\s*none))"
    # an absolute external src ...
    r"(?=[^>]*\bsrc\s*=\s*['\"]?(?:https?:)?//)"
    # ... that is not a known analytics/ad/consent host
    r"(?![^>]*\bsrc\s*=\s*['\"]?(?:https?:)?//(?:[\w-]+\.)*"
    r"(?:" + _IFRAME_HOST_ALTERNATION + r")(?=[\s/:'\"?#>]|$))"
    r"[^>]*>",
    re.IGNORECASE,
)

_JS_RULES: list[Rule] = [
    (
        "JS_HIDDEN_IFRAME",
        "hidden iframe pointing at an unknown external host",
        "high",
        _JS_HIDDEN_IFRAME,
    ),
    (
        "JS_EVAL_UNPACK",
        "eval(unpack/unescape) obfuscation",
        "medium",
        re.compile(r"eval\s*\(\s*(?:unescape|atob|String\.fromCharCode|decodeURIComponent)\s*\("),
    ),
    (
        "JS_META_REFRESH",
        "meta refresh redirect injection",
        "medium",
        re.compile(r"<meta[^>]+http-equiv\s*=\s*['\"]refresh['\"]", re.IGNORECASE),
    ),
]

_HTACCESS_RULES: list[Rule] = [
    (
        "HTACCESS_REWRITE_EXT",
        "RewriteRule redirecting to a host-less or raw-IP target (injection shape)",
        "high",
        re.compile(
            r"RewriteRule\s+\S+\s+https?://"
            r"(?:\s*(?:\[|$)|-?\d{1,3}(?:\.\d{1,3}){3})",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
    (
        "HTACCESS_REWRITE_MIGRATION",
        "RewriteRule redirecting to an external domain (configuration rewrite)",
        "medium",
        re.compile(
            r"RewriteRule\s+\S+\s+https?://"
            r"(?!\d{1,3}(?:\.\d{1,3}){3})(?!%\{HTTP_HOST\})[A-Za-z0-9]",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
    (
        "HTACCESS_PREPEND",
        "auto_prepend_file hijack",
        "high",
        re.compile(r"php_value\s+auto_prepend_file", re.IGNORECASE),
    ),
    (
        "HTACCESS_PHP_HANDLER",
        "image/document extension mapped to the PHP handler",
        "high",
        re.compile(
            r"(?:AddType|AddHandler|SetHandler)\s+"
            r"(?:application/x-httpd-php\S*|php[0-9]?-script)\s+"
            r"\S*\.(?:ico|jpe?g|png|gif|bmp|svg|webp|txt|dat|woff2?|ttf|eot)\b",
            re.IGNORECASE,
        ),
    ),
]

_INI_RULES: list[Rule] = [
    (
        "INI_AUTO_PREPEND",
        "auto_prepend_file hijack in a per-directory PHP ini",
        "high",
        re.compile(r"^\s*auto_prepend_file\s*=", re.IGNORECASE | re.MULTILINE),
    ),
    (
        "INI_ALLOW_URL_INCLUDE",
        "allow_url_include enabled in a per-directory PHP ini",
        "high",
        re.compile(r"^\s*allow_url_include\s*=\s*(?:on|1|true|yes)\b", re.IGNORECASE | re.MULTILINE),
    ),
    (
        "INI_AUTO_APPEND",
        "auto_append_file in a per-directory PHP ini",
        "medium",
        re.compile(r"^\s*auto_append_file\s*=", re.IGNORECASE | re.MULTILINE),
    ),
]

#: A crontab line starts with five time fields or an ``@`` shortcut.  Every
#: cron rule embeds this prefix, which is what restricts them to *crontab
#: content* instead of matching any script that happens to mention ``tmp``.
_CRON_LINE = (
    r"^\s*(?:@(?:reboot|yearly|annually|monthly|weekly|daily|hourly|midnight)\b"
    r"|(?:[\d*/,\-]+\s+){5})"
)

_CRON_RULES: list[Rule] = [
    (
        "CRON_WEBDIR_EXEC",
        "cron entry executing from a web-writable path",
        "medium",
        re.compile(
            _CRON_LINE + r"[^\n]*(?:/(?:public_html|www|wwwroot|html|tmp)\b"
            r"|/(?:wp-content/(?:uploads|cache)|uploads)/)",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
    (
        "CRON_REMOTE_FETCH",
        "cron entry fetching remote code at run time",
        "high",
        re.compile(
            _CRON_LINE + r"[^\n]*(?:curl|wget)[^\n]*"
            r"(?:\|[^\n]*\b(?:ba|z|k|da)?sh\b"
            r"|(?:-O|--output-document)\s*\S*(?:public_html|wwwroot|/www/|/html/))",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
]

_SHELL_RULES: list[Rule] = [
    (
        "SHELL_REVERSE_SHELL",
        "reverse shell to a raw TCP socket",
        "high",
        re.compile(
            # ``bash -i >& /dev/tcp/host/port 0>&1``
            r"bash\s+-i\s+>&"
            # ``nc -e /bin/sh host port``
            r"|\bnc\s+-e\s+/bin/(?:ba|z|k)?sh\b"
            # fifo-fed socket shell
            r"|mkfifo[^\n]*\bnc\b[^\n]*/bin/(?:ba|z|k)?sh\b"
            # ``exec 5<>/dev/tcp/host/port`` then a second fd redirect
            r"|\bexec\s+\d+<>/dev/(?:tcp|udp)/"
            # classic tail: connect raw and merge stderr into stdin
            r"|/dev/(?:tcp|udp)/\S+\s+0>&1\b",
            re.IGNORECASE,
        ),
    ),
]

#: Non-default kinds; every other rule is an injection.
_RULE_KINDS: dict[str, str] = {
    "HTACCESS_REWRITE_MIGRATION": KIND_CONFIG,
    "INI_AUTO_APPEND": KIND_CONFIG,
    "CRON_WEBDIR_EXEC": KIND_BEHAVIOR,
}

#: Cheap necessary conditions, checked against the lowercased content before a
#: rule's regex runs.  A pattern starting with ``\b`` or a lookaround defeats
#: CPython's literal-prefix optimisation, so these multi-alternative rules cost
#: one full scan per rule; on a 900 KB file that was ~20 ms each.  Every entry
#: here is a substring the pattern cannot match without, so skipping on a miss
#: is sound.  ``TestRuleCoverage`` fires every rule from a positive sample, so a
#: needle that is too narrow fails a test rather than silently disarming a rule.
_RULE_PREFILTERS: dict[str, tuple[str, ...]] = {
    "PHP_ASSERT_EVAL": ("assert",),
    "PHP_EVAL_REQUEST": ("eval",),
    "PHP_EVAL_VAR": ("eval",),
    "PHP_SHELL_EXEC": (
        "shell_exec",
        "system",
        "passthru",
        "exec",
        "popen",
        "proc_open",
        "pcntl_exec",
    ),
    "PHP_CREATE_FUNCTION_REQUEST": ("create_function",),
    # Every head literal is a prefix of a dangerous name, so the first character
    # of the name ('s', 'e', 'p', 'c', 'a') always follows an opening quote.
    "PHP_CONCAT_FUNC": ('"s', "'s", '"e', "'e", '"p', "'p", '"c', "'c", '"a', "'a"),
    # Same idea: a quoted dangerous name opens with one of these.
    "PHP_STRING_FUNC": ('"s', "'s", '"e', "'e", '"p', "'p", '"c', "'c", '"a', "'a"),
    "PHP_REMOTE_INCL": ("include", "require"),
    "PHP_INCLUDE_REQUEST": ("include", "require"),
    # .htaccess / .user.ini
    "HTACCESS_REWRITE_EXT": ("rewriterule",),
    "HTACCESS_REWRITE_MIGRATION": ("rewriterule",),
    "HTACCESS_PREPEND": ("auto_prepend_file",),
    "HTACCESS_PHP_HANDLER": ("addtype", "addhandler", "sethandler"),
    "INI_AUTO_PREPEND": ("auto_prepend_file",),
    "INI_AUTO_APPEND": ("auto_append_file",),
    "INI_ALLOW_URL_INCLUDE": ("allow_url_include",),
    # JavaScript / HTML
    "JS_HIDDEN_IFRAME": ("<iframe",),
    "JS_EVAL_UNPACK": ("eval",),
    "JS_META_REFRESH": ("refresh",),
    # crontabs and shell scripts
    "CRON_WEBDIR_EXEC": ("public_html", "/www", "/html", "/tmp", "uploads", "/cache"),
    "CRON_REMOTE_FETCH": ("curl", "wget"),
    "SHELL_REVERSE_SHELL": ("bash", "/bin/", "mkfifo", "/dev/"),
}

# --- ruleset selection ----------------------------------------------------

#: Extensions PHP will execute (some only behind a handler mapping, which is
#: exactly why they must never be skipped).
PHP_EXTENSIONS: tuple[str, ...] = (
    ".php",
    ".php3",
    ".php4",
    ".php5",
    ".php7",
    ".php8",
    ".phtml",
    ".pht",
    ".phar",
    ".inc",
)

_JS_EXTENSIONS: tuple[str, ...] = (".js", ".mjs", ".cjs", ".html", ".htm", ".xhtml", ".shtml", ".svg")

_INI_EXTENSIONS: tuple[str, ...] = (".ini",)

#: Script extensions that get the shell ruleset (reverse shells, not cron).
_SHELL_EXTENSIONS: tuple[str, ...] = (".sh", ".bash", ".zsh", ".ksh", ".cgi", ".pl", ".py", ".rb")

#: A crontab is identified by its path (``/var/spool/cron/<user>``,
#: ``/etc/cron.d/<name>``) or by its filename -- never by "it is a .sh file".
_CRON_NAMES: tuple[str, ...] = ("crontab", "cron", "cron.d", "crontab.txt")
_CRON_NAME_PREFIXES: tuple[str, ...] = ("cron.", "crontab.", "cron-", "crontab-")
_CRON_NAME_SUFFIXES: tuple[str, ...] = (".cron", ".crontab")

_CRON_PATH_MARKERS: tuple[str, ...] = (
    "/cron.d/",
    "/cron.daily/",
    "/cron.hourly/",
    "/cron.monthly/",
    "/cron.weekly/",
    "/spool/cron/",
    "/crontabs/",
)

#: Extensions whose files are static assets: a ``<?php`` tag inside one is far
#: more likely a documentation/code-sample artefact than an executable file,
#: so content sniffing is skipped for them.
_SNIFF_EXCLUDED_EXTENSIONS: tuple[str, ...] = (
    ".bat",
    ".bash",
    ".cfg",
    ".conf",
    ".css",
    ".csv",
    ".htm",
    ".html",
    ".ini",
    ".js",
    ".json",
    ".less",
    ".log",
    ".map",
    ".md",
    ".mjs",
    ".cjs",
    ".ps1",
    ".scss",
    ".sh",
    ".shtml",
    ".svg",
    ".tf",
    ".toml",
    ".txt",
    ".xhtml",
    ".xml",
    ".yaml",
    ".yml",
)

_PHP_OPEN_TAG = re.compile(r"<\?(?:php\b|=)", re.IGNORECASE)

_MAX_SCAN_BYTES = 2 * 1024 * 1024


def looks_like_php(content: str) -> bool:
    """True when *content* contains a real PHP open tag (``<?php``/``<?=``)."""
    return _PHP_OPEN_TAG.search(content) is not None


def _normalise_path(path: str) -> str:
    return path.replace("\\", "/")


def _is_crontab(path: str) -> bool:
    """True when *path* names a crontab file rather than an ordinary script."""
    lowered = _normalise_path(path).lower()
    name = lowered.rsplit("/", 1)[-1]
    if name in _CRON_NAMES:
        return True
    if name.endswith(_CRON_NAME_SUFFIXES):
        return True
    if name.startswith(_CRON_NAME_PREFIXES):
        return True
    return any(marker in lowered for marker in _CRON_PATH_MARKERS)


def _rulesets_for(path: str, content: str) -> list[list[Rule]]:
    """Pick the rule tables that apply to *path*.

    Extension mapping is primary; PHP content sniffing is the safety net for
    files with an innocuous extension (``.ico``, ``.suspected``, ...) that
    contain executable PHP.
    """
    lowered = _normalise_path(path).lower()
    name = lowered.rsplit("/", 1)[-1]
    sets: list[list[Rule]] = []

    if lowered.endswith(PHP_EXTENSIONS):
        sets.append(_PHP_RULES)
    elif looks_like_php(content) and not lowered.endswith(_SNIFF_EXCLUDED_EXTENSIONS):
        sets.append(_PHP_RULES)

    if lowered.endswith(_JS_EXTENSIONS):
        sets.append(_JS_RULES)

    if lowered.endswith(".htaccess"):
        sets.append(_HTACCESS_RULES)

    if lowered.endswith(_INI_EXTENSIONS):
        sets.append(_INI_RULES)

    if lowered.endswith(_SHELL_EXTENSIONS) or name in _CRON_NAMES:
        sets.append(_SHELL_RULES)

    # Cron rules only ever run against crontab content: a backup script that
    # mentions /var/tmp or public_html is normal maintenance, not an IOC.
    if _is_crontab(path):
        sets.append(_CRON_RULES)

    return sets


def scan_content(path: str, content: str) -> HeuristicReport:
    """Scan *content* with the rule tables that apply to *path*."""
    report = HeuristicReport()
    seen: set[str] = set()
    lowered: str | None = None
    for rules in _rulesets_for(path, content):
        for rule_id, description, severity, pattern in rules:
            if rule_id in seen:
                continue
            seen.add(rule_id)
            needles = _RULE_PREFILTERS.get(rule_id)
            if needles is not None:
                if lowered is None:
                    lowered = content.lower()
                if not any(needle in lowered for needle in needles):
                    continue
            if pattern.search(content):
                report.hits.append(
                    HeuristicHit(
                        rule_id=rule_id,
                        description=description,
                        severity=severity,
                        kind=_RULE_KINDS.get(rule_id, KIND_INJECTION),
                    )
                )
    return report


def scan_file(
    path: str,
    max_bytes: int = _MAX_SCAN_BYTES,
    *,
    allowlist: HeuristicAllowlist | None = None,
    account: str | None = None,
) -> HeuristicReport:
    """Scan *path*; optionally suppress hits pinned in *allowlist*.

    The hash an allowlist entry must pin is the sha256 of the bytes the
    scanner read: the whole file whenever it fits in *max_bytes* (the normal
    case), which is also what :func:`file_sha256` returns.
    """
    try:
        with open(path, "rb") as f:
            raw = f.read(max_bytes)
    except OSError as exc:
        log.debug("heuristics: cannot read %s: %s", path, exc)
        return HeuristicReport()
    try:
        text = raw.decode("utf-8", errors="replace")
    except Exception:
        return HeuristicReport()
    report = scan_content(path, text)
    if allowlist is not None and (report.hits or report.suppressed):
        report = allowlist.apply(
            report,
            account=account,
            path=path,
            sha256=hashlib.sha256(raw).hexdigest(),
        )
    return report


# --- allowlist ------------------------------------------------------------

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_PATH_GLOB_CHARS = frozenset("*?[")
ALLOWLIST_VERSION = 1
#: Filename used by :func:`default_allowlist_path` inside the state directory.
ALLOWLIST_FILENAME = "heuristics-allowlist.json"


def file_sha256(path: str | Path, chunk_size: int = 1 << 20) -> str:
    """Return the sha256 hex digest of the file at *path*."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def content_sha256(content: str) -> str:
    """Return the sha256 an allowlist entry should pin for *content*.

    Matches :func:`scan_file`'s hash for any text file the heuristics read:
    both use UTF-8 with ``surrogateescape``-equivalent byte fidelity for
    valid UTF-8 input.
    """
    return hashlib.sha256(content.encode("utf-8", errors="surrogateescape")).hexdigest()


def default_allowlist_path(state_dir: str | Path) -> Path:
    """Path the CLI/policy layer is expected to persist the allowlist to."""
    return Path(state_dir) / ALLOWLIST_FILENAME


def _account_allows(pinned: str | None, account: str | None) -> bool:
    if pinned is None or pinned in ("", "*"):
        return True
    return account is not None and pinned == account


def _path_matches(pattern: str, path: str) -> bool:
    pattern = _normalise_path(pattern)
    path = _normalise_path(path)
    if not pattern:
        return False
    if pattern == path:
        return True
    if _PATH_GLOB_CHARS.intersection(pattern):
        return fnmatch.fnmatchcase(path, pattern)
    if pattern.endswith("/"):
        return path.startswith(pattern)
    return False


@dataclass(frozen=True)
class AllowlistEntry:
    """A hash-pinned "this file is safe" entry.

    Attributes:
        path: Exact path or fnmatch pattern (``*``/``?``/``[...]``).  A
            trailing ``/`` pins a whole directory.
        sha256: Full sha256 hex digest of the pinned content.  The file stops
            matching as soon as its bytes change, so new content cannot hide
            behind an old pin.
        account: cPanel account the entry belongs to; ``None``/``""``/``"*"``
            matches any account.
        rule_ids: Rules to suppress; empty means every rule.
        reason: Operator-facing note (who marked it safe and why).
        created_at: Unix timestamp when the pin was created.
    """

    path: str
    sha256: str
    account: str | None = None
    rule_ids: tuple[str, ...] = ()
    reason: str = ""
    created_at: float = 0.0

    def matches(
        self,
        *,
        path: str,
        sha256: str,
        account: str | None,
        rule_id: str | None = None,
    ) -> bool:
        if self.sha256.lower() != sha256.strip().lower():
            return False
        if not _account_allows(self.account, account):
            return False
        if not _path_matches(self.path, path):
            return False
        return not self.rule_ids or (rule_id is not None and rule_id in self.rule_ids)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "account": self.account,
            "rule_ids": list(self.rule_ids),
            "reason": self.reason,
            "created_at": self.created_at,
        }


def _entry_from_dict(data: Any) -> AllowlistEntry | None:
    if not isinstance(data, dict):
        return None
    path = data.get("path")
    sha256 = data.get("sha256")
    if not isinstance(path, str) or not isinstance(sha256, str):
        return None
    digest = sha256.strip().lower()
    if not _SHA256_RE.fullmatch(digest):
        log.warning("allowlist: skipping entry with invalid sha256 for %s", path)
        return None
    account = data.get("account")
    raw_rules = data.get("rule_ids")
    rule_ids: tuple[str, ...] = ()
    if isinstance(raw_rules, list):
        rule_ids = tuple(str(rule) for rule in raw_rules)
    reason = data.get("reason")
    created_at = data.get("created_at")
    return AllowlistEntry(
        path=_normalise_path(path),
        sha256=digest,
        account=account if isinstance(account, str) else None,
        rule_ids=rule_ids,
        reason=reason if isinstance(reason, str) else "",
        created_at=float(created_at) if isinstance(created_at, (int, float)) else 0.0,
    )


class HeuristicAllowlist:
    """Hash-pinned "mark as safe" list, consultable per account and path.

    Typical policy-layer use::

        allowed = allowlist.allows(
            account=owner, path=finding_path, sha256=file_sha256(finding_path)
        )

    or, at scan time, ``scan_file(path, allowlist=allowlist, account=owner)``.
    """

    def __init__(self, entries: Iterable[AllowlistEntry] = ()) -> None:
        self._entries: list[AllowlistEntry] = list(entries)

    def __len__(self) -> int:
        return len(self._entries)

    def __iter__(self) -> Iterator[AllowlistEntry]:
        return iter(self._entries)

    @property
    def entries(self) -> tuple[AllowlistEntry, ...]:
        return tuple(self._entries)

    def pin(
        self,
        *,
        path: str,
        sha256: str,
        account: str | None = None,
        rule_ids: Iterable[str] = (),
        reason: str = "",
        created_at: float | None = None,
    ) -> AllowlistEntry:
        """Pin *sha256* for *path* so matching hits stop being reported.

        Raises:
            ValueError: *sha256* is not a full sha256 hex digest.
        """
        digest = sha256.strip().lower()
        if not _SHA256_RE.fullmatch(digest):
            raise ValueError(
                f"allowlist entries must pin a full sha256 hex digest, got {sha256!r}"
            )
        entry = AllowlistEntry(
            path=_normalise_path(path),
            sha256=digest,
            account=account,
            rule_ids=tuple(rule_ids),
            reason=reason,
            created_at=time.time() if created_at is None else created_at,
        )
        self._entries.append(entry)
        log.info(
            "allowlist: pinned %s (account=%s sha256=%s rules=%s)",
            entry.path,
            entry.account or "*",
            digest[:12],
            ", ".join(entry.rule_ids) or "all",
        )
        return entry

    def unpin(
        self,
        *,
        path: str | None = None,
        sha256: str | None = None,
        account: str | None = None,
    ) -> int:
        """Remove entries matching every given filter; return the count removed."""
        wanted_path = _normalise_path(path) if path is not None else None
        wanted_sha = sha256.strip().lower() if sha256 is not None else None
        kept: list[AllowlistEntry] = []
        removed = 0
        for entry in self._entries:
            if (
                (wanted_path is None or entry.path == wanted_path)
                and (wanted_sha is None or entry.sha256 == wanted_sha)
                and (account is None or entry.account == account)
            ):
                removed += 1
                continue
            kept.append(entry)
        self._entries = kept
        return removed

    def matching(
        self,
        *,
        account: str | None,
        path: str,
        sha256: str,
        rule_id: str | None = None,
    ) -> AllowlistEntry | None:
        """Return the first entry authorising *rule_id* on this file, if any."""
        for entry in self._entries:
            if entry.matches(account=account, path=path, sha256=sha256, rule_id=rule_id):
                return entry
        return None

    def allows(
        self,
        *,
        account: str | None,
        path: str,
        sha256: str,
        rule_id: str | None = None,
    ) -> bool:
        """True when an entry pins this account/path/content (and rule)."""
        return self.matching(account=account, path=path, sha256=sha256, rule_id=rule_id) is not None

    def apply(
        self,
        report: HeuristicReport,
        *,
        account: str | None,
        path: str,
        sha256: str,
    ) -> HeuristicReport:
        """Return a copy of *report* with allowlisted hits moved to ``suppressed``."""
        if not self._entries or not report.hits:
            return report
        kept: list[HeuristicHit] = []
        suppressed: list[HeuristicHit] = list(report.suppressed)
        for hit in report.hits:
            entry = self.matching(
                account=account, path=path, sha256=sha256, rule_id=hit.rule_id
            )
            if entry is None:
                kept.append(hit)
                continue
            suppressed.append(hit)
            log.info(
                "allowlist: suppressed %s on %s (account=%s, %s)",
                hit.rule_id,
                path,
                account or "*",
                entry.reason or "no reason recorded",
            )
        if len(kept) == len(report.hits):
            return report
        return HeuristicReport(hits=kept, suppressed=suppressed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": ALLOWLIST_VERSION,
            "entries": [entry.to_dict() for entry in self._entries],
        }

    @classmethod
    def from_dict(cls, data: Any) -> HeuristicAllowlist:
        if not isinstance(data, dict):
            return cls()
        raw_entries = data.get("entries")
        if not isinstance(raw_entries, list):
            return cls()
        entries: list[AllowlistEntry] = []
        for item in raw_entries:
            entry = _entry_from_dict(item)
            if entry is not None:
                entries.append(entry)
        return cls(entries)

    @classmethod
    def load(cls, path: str | Path) -> HeuristicAllowlist:
        """Load the allowlist from JSON *path*; a missing file is empty."""
        target = Path(path)
        try:
            raw = target.read_text(encoding="utf-8")
        except FileNotFoundError:
            return cls()
        except OSError as exc:
            log.warning("allowlist: cannot read %s: %s", target, exc)
            return cls()
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            log.warning("allowlist: invalid JSON in %s: %s", target, exc)
            return cls()
        return cls.from_dict(data)

    def save(self, path: str | Path) -> Path:
        """Persist the allowlist as JSON, creating parent directories."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return target
