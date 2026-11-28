"""WAF rule pack loading, validation and request evaluation.

Rule packs are JSON files shared between the Python agent and the PHP sensor.
Patterns are PCRE-compatible (no delimiters, ``flags`` holds modifier letters
such as ``i``); every pattern is compiled with :mod:`re` at load time so a bad
pattern fails fast with the offending rule id.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from pillar_hub._vendor.logging_setup import get_logger

log = get_logger(__name__)

#: Targets a rule may inspect.
TARGETS = ("GET", "POST", "COOKIE", "UA")

#: Recognized severity levels, ordered low -> high.
SEVERITIES = ("low", "medium", "high")

#: Recognized actions.
ACTIONS = ("block", "log")

#: Maximum characters kept as evidence for a hit.
MAX_EVIDENCE_LEN = 32

#: Control characters (except tab) stripped from evidence.
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class RulePackError(Exception):
    """Raised when a rule pack cannot be parsed or a pattern fails to compile."""


def _sanitize_evidence(value: str, limit: int = MAX_EVIDENCE_LEN) -> str:
    """Strip control characters and cap the evidence length."""
    cleaned = _CONTROL_CHARS.sub("", value)
    return cleaned[:limit]


def _compile_flags(flags: str) -> re.RegexFlag:
    """Translate PCRE modifier letters to Python ``re`` flags."""
    mapping = {
        "i": re.IGNORECASE,
        "m": re.MULTILINE,
        "s": re.DOTALL,
        "x": re.VERBOSE,
        "u": re.UNICODE,
    }
    result = re.NOFLAG
    for ch in flags or "":
        flag = mapping.get(ch)
        if flag is None:
            raise RulePackError(f"unsupported pattern flag {ch!r}")
        result |= flag
    return result


@dataclass(frozen=True)
class WafRule:
    """A single compiled WAF rule."""

    id: str
    severity: str
    action: str
    targets: tuple[str, ...]
    pattern: re.Pattern[str]
    flags: str
    description: str
    tags: tuple[str, ...]


@dataclass(frozen=True)
class WafHit:
    """A rule match against one request parameter.

    ``param`` carries only the parameter name; ``evidence`` is a sanitized,
    length-capped excerpt of the matched value.
    """

    rule_id: str
    severity: str
    action: str
    target: str
    param: str
    evidence: str


@dataclass
class RulePack:
    """A named, versioned collection of compiled WAF rules."""

    name: str
    version: str
    rules: list[WafRule] = field(default_factory=list)

    @classmethod
    def load(cls, path: Path) -> RulePack:
        """Parse and compile a rule pack from a JSON file.

        Raises:
            RulePackError: on invalid JSON, a bad schema, or a pattern that
                does not compile (the error message includes the rule id).
        """
        path = Path(path)
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise RulePackError(f"cannot read rule pack {path}: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise RulePackError(f"invalid JSON in rule pack {path}: {exc}") from exc
        if not isinstance(raw, dict):
            raise RulePackError(f"rule pack {path} must be a JSON object")
        name = raw.get("name")
        version = raw.get("version")
        entries = raw.get("rules")
        if not isinstance(name, str) or not name:
            raise RulePackError(f"rule pack {path} is missing a 'name' string")
        if not isinstance(version, str) or not version:
            raise RulePackError(f"rule pack {path} is missing a 'version' string")
        if not isinstance(entries, list):
            raise RulePackError(f"rule pack {path} is missing a 'rules' list")

        rules: list[WafRule] = []
        for index, entry in enumerate(entries):
            rules.append(cls._build_rule(path, index, entry))
        log.debug("loaded rule pack %s v%s (%d rules) from %s", name, version, len(rules), path)
        return cls(name=name, version=version, rules=rules)

    @staticmethod
    def _build_rule(path: Path, index: int, entry: object) -> WafRule:
        """Validate one rule entry and compile its pattern."""
        where = f"rule #{index} in {path}"
        if not isinstance(entry, dict):
            raise RulePackError(f"{where} must be an object")
        rule_id = entry.get("id")
        if not isinstance(rule_id, str) or not rule_id:
            raise RulePackError(f"{where} is missing an 'id' string")
        where = f"rule {rule_id} in {path}"

        severity = entry.get("severity")
        if severity not in SEVERITIES:
            raise RulePackError(f"{where} has invalid severity {severity!r}")
        action = entry.get("action")
        if action not in ACTIONS:
            raise RulePackError(f"{where} has invalid action {action!r}")

        targets = entry.get("targets")
        if not isinstance(targets, list) or not targets:
            raise RulePackError(f"{where} needs a non-empty 'targets' list")
        for target in targets:
            if target not in TARGETS:
                raise RulePackError(f"{where} has invalid target {target!r}")

        pattern = entry.get("pattern")
        if not isinstance(pattern, str) or not pattern:
            raise RulePackError(f"{where} needs a non-empty 'pattern' string")
        flags = entry.get("flags", "")
        if not isinstance(flags, str):
            raise RulePackError(f"{where} has invalid 'flags'")

        description = entry.get("description", "")
        if not isinstance(description, str):
            raise RulePackError(f"{where} has invalid 'description'")
        tags = entry.get("tags", [])
        if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
            raise RulePackError(f"{where} has invalid 'tags'")

        try:
            compiled = re.compile(pattern, _compile_flags(flags))
        except re.error as exc:
            raise RulePackError(f"{where}: pattern does not compile: {exc}") from exc

        return WafRule(
            id=rule_id,
            severity=severity,
            action=action,
            targets=tuple(targets),
            pattern=compiled,
            flags=flags,
            description=description,
            tags=tuple(tags),
        )

    def validate(self) -> list[str]:
        """Return non-fatal warnings (duplicate ids, missing descriptions, ...)."""
        warnings: list[str] = []
        seen: set[str] = set()
        for rule in self.rules:
            if rule.id in seen:
                warnings.append(f"duplicate rule id: {rule.id}")
            seen.add(rule.id)
            if not rule.description:
                warnings.append(f"rule {rule.id} has no description")
            if not rule.tags:
                warnings.append(f"rule {rule.id} has no tags")
        return warnings


class RuleEngine:
    """Evaluates compiled rules against request parameters in a single pass."""

    def __init__(self, pack: RulePack) -> None:
        self._pack = pack

    @property
    def pack(self) -> RulePack:
        return self._pack

    def inspect(self, params: dict[str, str], targets: list[str] | None = None) -> list[WafHit]:
        """Inspect ``params`` against rules whose targets intersect ``targets``.

        ``targets`` maps each param dict to a request target (e.g. ``["GET"]``);
        ``None`` means every rule applies regardless of its target list.
        """
        allowed = set(targets) if targets is not None else None
        hits: list[WafHit] = []
        for rule in self._pack.rules:
            if allowed is not None and not allowed.intersection(rule.targets):
                continue
            for param, value in params.items():
                match = rule.pattern.search(value)
                if match is None:
                    continue
                hits.append(
                    WafHit(
                        rule_id=rule.id,
                        severity=rule.severity,
                        action=rule.action,
                        target=allowed_target(rule.targets, allowed),
                        param=param,
                        evidence=_sanitize_evidence(value),
                    )
                )
                break
        return hits

    def evaluate_request(
        self,
        get: dict[str, str],
        post: dict[str, str],
        cookie: dict[str, str],
        user_agent: str,
    ) -> list[WafHit]:
        """Evaluate a full request; the UA is inspected under target ``"UA"``."""
        hits: list[WafHit] = []
        hits.extend(self.inspect(get, ["GET"]))
        hits.extend(self.inspect(post, ["POST"]))
        hits.extend(self.inspect(cookie, ["COOKIE"]))
        hits.extend(self.inspect({"user_agent": user_agent}, ["UA"]) if user_agent else [])
        return hits


def allowed_target(rule_targets: tuple[str, ...], allowed: set[str] | None) -> str:
    """Pick the target label for a hit: the first rule target allowed here."""
    if allowed is None:
        return rule_targets[0]
    for target in rule_targets:
        if target in allowed:
            return target
    return rule_targets[0]


class RulePackSet:
    """Multiple rule packs with cross-pack rule-id deduplication (first wins)."""

    def __init__(self) -> None:
        self._packs: list[RulePack] = []
        self._rules: list[WafRule] = []
        self._seen: set[str] = set()
        self._dropped: dict[str, list[str]] = {}

    @classmethod
    def load_dir(cls, directory: Path) -> RulePackSet:
        """Load every ``*.json`` pack in ``directory`` (sorted for determinism)."""
        pack_set = cls()
        directory = Path(directory)
        for path in sorted(directory.glob("*.json")):
            try:
                pack = RulePack.load(path)
            except RulePackError as exc:
                log.warning("skipping rule pack %s: %s", path, exc)
                continue
            pack_set.add(pack)
        return pack_set

    def add(self, pack: RulePack) -> None:
        """Add a pack, deduping rule ids against previously added packs."""
        dropped: list[str] = []
        for rule in pack.rules:
            if rule.id in self._seen:
                dropped.append(rule.id)
                continue
            self._seen.add(rule.id)
            self._rules.append(rule)
        self._packs.append(pack)
        if dropped:
            self._dropped[pack.name] = dropped
            log.debug("pack %s: skipped duplicate rule ids %s", pack.name, ", ".join(dropped))

    @property
    def packs(self) -> list[RulePack]:
        return list(self._packs)

    def dropped_rule_ids(self) -> dict[str, list[str]]:
        """Duplicate rule ids skipped per pack name."""
        return {name: list(ids) for name, ids in self._dropped.items()}

    def all_rules(self) -> list[WafRule]:
        """All deduplicated rules across packs, in load order."""
        return list(self._rules)

    def engine(self) -> RuleEngine:
        """A merged engine over every deduplicated rule."""
        merged = RulePack(name="merged", version="0", rules=list(self._rules))
        return RuleEngine(merged)

    def inspect(self, params: dict[str, str], targets: list[str] | None = None) -> list[WafHit]:
        """Delegate to the merged engine."""
        return self.engine().inspect(params, targets)
