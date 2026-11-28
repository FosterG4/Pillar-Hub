"""Optional YARA engine. Falls back gracefully when yara-python is absent."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from pillar_hub._vendor.logging_setup import get_logger

log = get_logger(__name__)

try:
    import yara  # type: ignore[import-untyped]

    YARA_AVAILABLE = True
except ImportError:
    yara = None  # type: ignore[assignment]
    YARA_AVAILABLE = False


@dataclass
class YaraMatch:
    rule: str
    namespace: str
    tags: list[str] = field(default_factory=list)


# Minimal built-in ruleset used when no external rules directory is configured.
BUILTIN_RULES = r'''
rule Webshell_PHP_Obfuscated_Eval
{
    meta:
        description = "PHP webshell using nested decode chains"
        severity = "high"
    strings:
        $a = /eval\s*\(\s*(gzinflate|gzuncompress|base64_decode|str_rot13)\s*\(/ ascii
        $b = /\$_(GET|POST|REQUEST|COOKIE)\s*\[/ ascii
    condition:
        $a and $b
}

rule Webshell_PHP_Simple_Cmd
{
    meta:
        description = "PHP command execution webshell"
        severity = "high"
    strings:
        $a = /\b(shell_exec|system|passthru|exec|popen)\s*\(/ ascii
        $b = /\$_(GET|POST|REQUEST|COOKIE)\s*\[/ ascii
    condition:
        $a and $b
}

rule PHP_Obfuscated_Payload
{
    meta:
        description = "Long packed payload with decode primitives"
        severity = "medium"
    strings:
        $a = /['\"][0-9a-fA-F]{512,}['\"]/ ascii
        $b = /(base64_decode|gzinflate|str_rot13|chr\s*\(\s*\d+\s*\)\s*\.)/ ascii
    condition:
        $a and $b
}
'''


class YaraEngine:
    def __init__(self, rules_dir: Path | None = None) -> None:
        self._rules_dir = rules_dir
        self._rules = None
        self._rule_count = 0
        self._skipped = 0
        if not YARA_AVAILABLE:
            log.info("yara-python not installed; YARA scanning disabled")
            return
        try:
            if rules_dir and rules_dir.is_dir():
                self._compile_dir(rules_dir)
            if self._rules is None:
                self._rules = yara.compile(source=BUILTIN_RULES)
                self._rule_count = 3
        except Exception:
            log.exception("failed to compile YARA rules; YARA scanning disabled")
            self._rules = None
            self._rule_count = 0

    @property
    def rules_dir(self) -> Path | None:
        return self._rules_dir

    def reload(self, rules_dir: Path | None = None) -> bool:
        """Recompile the rule set in place, optionally from a new directory.

        A hub installs new rules under the state directory while the agent is
        running; without this the process keeps matching yesterday's rules until
        someone restarts it, and a rule published to fix a false positive has no
        effect until then. The compile is all-or-nothing: if the new directory
        yields nothing usable, the previous rule set is kept rather than
        disabling YARA on a live server.

        Args:
            rules_dir: Directory to load instead. ``None`` reloads the current.

        Returns:
            ``True`` when the rule set changed, ``False`` when YARA is
            unavailable or the reload failed and the old rules were retained.
        """
        if not YARA_AVAILABLE:
            return False
        target = rules_dir if rules_dir is not None else self._rules_dir
        previous_rules = self._rules
        previous_count = self._rule_count
        previous_skipped = self._skipped
        previous_dir = self._rules_dir

        self._rules = None
        self._rule_count = 0
        self._skipped = 0
        self._rules_dir = target
        try:
            if target and target.is_dir():
                self._compile_dir(target)
            if self._rules is None:
                self._rules = yara.compile(source=BUILTIN_RULES)
                self._rule_count = 3
        except Exception:
            log.exception("YARA reload failed; keeping the previous rule set")
            self._rules = previous_rules
            self._rule_count = previous_count
            self._skipped = previous_skipped
            self._rules_dir = previous_dir
            return False

        if self._rules is None and previous_rules is not None:
            self._rules = previous_rules
            self._rule_count = previous_count
            self._skipped = previous_skipped
            self._rules_dir = previous_dir
            return False

        log.info(
            "YARA: reloaded %d rule files from %s (%d skipped)",
            self._rule_count,
            target,
            self._skipped,
        )
        return True

    def _compile_dir(self, rules_dir: Path) -> None:
        """Compile the built-in rules plus every .yar/.yara file in `rules_dir`.

        The built-in PHP/webshell rules are always included: the YARAify pack
        is Windows-PE malware, which would otherwise replace the rules that
        matter most on a hosting server.
        """
        sources: dict[str, str] = {"pillar_builtin": BUILTIN_RULES}
        for pattern in ("*.yar", "*.yara"):
            for p in sorted(rules_dir.glob(pattern)):
                try:
                    sources[p.stem] = p.read_text(encoding="utf-8", errors="replace")
                except OSError as exc:
                    # Antivirus can lock a freshly written rule file.
                    self._skipped += 1
                    log.debug("YARA: cannot read %s (%s)", p.name, exc)

        good = self._largest_compilable(sources)
        if not good:
            return

        # yara.Rules cannot be merged, so the final compile must be one call.
        self._rules = yara.compile(sources=good)
        self._rule_count = len(good)
        log.info(
            "YARA: compiled %d rule files from %s (%d skipped)",
            self._rule_count,
            rules_dir,
            self._skipped,
        )

    def _largest_compilable(self, sources: dict[str, str]) -> dict[str, str]:
        """Return the largest subset of `sources` that compiles as one unit.

        A single malformed rule in a 2000-file pack must not disable YARA, so
        on failure we bisect to isolate the offenders. The happy path is a
        single compile call.
        """
        try:
            yara.compile(sources=sources)
            return sources
        except Exception:
            pass

        if len(sources) == 1:
            name = next(iter(sources))
            self._skipped += 1
            log.debug("YARA: skipping rule %s (does not compile)", name)
            return {}

        names = list(sources)
        mid = len(names) // 2
        left = self._largest_compilable({n: sources[n] for n in names[:mid]})
        right = self._largest_compilable({n: sources[n] for n in names[mid:]})
        merged = {**left, **right}

        if len(merged) < len(sources):
            # Each half compiles alone; confirm they still compile together
            # (duplicate rule names across files are the usual culprit).
            try:
                yara.compile(sources=merged)
            except Exception:
                log.debug("YARA: cross-file conflict, keeping the first half only")
                return left
        return merged

    @property
    def available(self) -> bool:
        return self._rules is not None

    @property
    def rule_count(self) -> int:
        """Number of rule files (or built-in rules) compiled."""
        return self._rule_count

    @property
    def skipped_count(self) -> int:
        """Number of rule files that could not be read or compiled."""
        return self._skipped

    def scan_data(self, data: bytes, timeout: int = 30) -> list[YaraMatch]:
        """Scan an in-memory buffer (used by tests and WAF upload inspection)."""
        if self._rules is None:
            return []
        try:
            matches = self._rules.match(data=data, timeout=timeout)
        except Exception as exc:
            log.debug("yara data scan error: %s", exc)
            return []
        return [
            YaraMatch(rule=m.rule, namespace=m.namespace, tags=list(m.tags)) for m in matches
        ]

    def scan_file(self, path: Path, timeout: int = 30) -> list[YaraMatch]:
        if self._rules is None:
            return []
        try:
            matches = self._rules.match(str(path), timeout=timeout)
        except Exception as exc:
            log.debug("yara scan error on %s: %s", path, exc)
            return []
        return [
            YaraMatch(rule=m.rule, namespace=m.namespace, tags=list(m.tags)) for m in matches
        ]
