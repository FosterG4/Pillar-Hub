"""Settings for the central Pillar hub.

The hub is its own server: it pulls threat intel from upstream feeds, builds a
signed snapshot and writes static files into a web root. It shares no filesystem
with any cPanel client, so every path here is hub-local.

The feed clients themselves are imported from the Pillar agent package
(``pillar.intel.*``) and were written against ``pillar.config.Settings``; the
mapping in :func:`pillar_settings` is the single place that adapts one to the
other, so the upstream clients stay untouched.
"""

from __future__ import annotations

from pathlib import Path
from typing import Final, Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class HubSettings(BaseSettings):
    """Hub configuration, read from ``PILLAR_HUB_*`` environment variables."""

    model_config = SettingsConfigDict(
        env_prefix="PILLAR_HUB_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- paths ---
    state_dir: Path = Path("/var/lib/pillar-hub")
    web_root: Path = Path("/var/www/pillar-hub")
    cache_db: Path | None = None
    yara_rules_dir: Path | None = None
    build_root: Path | None = None

    # --- publication ---
    channel: str = "stable"
    snapshot_ttl_hours: int = Field(default=168, ge=1)
    retain_snapshots: int = Field(default=5, ge=1)
    min_client_version: str = "0.1.0"

    # --- collection ---
    collect_interval_seconds: int = Field(default=300, ge=30)
    upstream_min_gap_seconds: float = Field(default=2.0, ge=0.0)
    malwarebazaar_auth_key: SecretStr = SecretStr("")
    otx_api_key: SecretStr = SecretStr("")
    #: The upstream YARAify pack. Defaults to **off**: on live data it was 61.4 %
    #: of the published snapshot and it is Windows-PE oriented, while the hub
    #: ships to PHP/WordPress hosting servers. See ``docs/collector-audit.md``.
    #: Set ``PILLAR_HUB_YARAIFY_ENABLED=1`` to opt back in.
    yaraify_enabled: bool = False
    urlhaus_enabled: bool = True
    mb_batches_enabled: bool = False
    mb_batches_kind: Literal["hourly", "daily"] = "hourly"
    #: Non-hash indicator types that reach the ``iocs`` part. The client's only
    #: matcher consumes hashes; ``url`` is kept because it is the one non-hash
    #: class that describes the web, and dropping the rest cuts dead payload.
    #: Comma-separated in the environment, e.g. ``PILLAR_HUB_IOC_TYPES=url``.
    ioc_types: str = "url"
    #: Where the structured rule tree lives (HC-2 layout: ``INDEX.json``,
    #: ``NOTICE.txt`` and ``<source_id>/<path>.yar``). When ``INDEX.json`` exists
    #: here the builder ships this tree instead of the legacy YARAify directory.
    rules_dir: Path | None = None

    # Per-feed cadences. These are the hub's own knobs now that the feed clients
    # are vendored: the hub is the ONLY puller, so it must respect each upstream
    # feed's minimum interval itself rather than inheriting a client's defaults.
    mb_recent_interval_minutes: int = Field(default=15, ge=5)
    mb_full_interval_hours: int = Field(default=24, ge=1)
    otx_interval_minutes: int = Field(default=60, ge=10)
    yaraify_interval_minutes: int = Field(default=60, ge=5)
    urlhaus_interval_minutes: int = Field(default=15, ge=5)

    # --- signing ---
    signing_key: Path | None = None
    public_keys: str = ""

    # --- QA gate ---
    qa_benign_corpus_dir: Path | None = None
    #: Upstream YARA rules proven unsafe by the benign corpus, with the reason
    #: each is denied. Defaults to the file shipped in ``pillar_hub/data/``.
    yara_rule_denylist: Path | None = None
    qa_max_skipped_rule_ratio: float = Field(default=0.10, ge=0.0, le=1.0)
    qa_max_item_drop_ratio: float = Field(default=0.25, ge=0.0, le=1.0)
    #: An explicit, human-supplied reason that lets the ``yara-rules`` part fall
    #: below the item-drop floor described by :attr:`qa_max_item_drop_ratio`.
    #:
    #: Replacing the 2,020-file YARAify pack with a few hundred curated
    #: PHP/WordPress rules is a deliberate ~85 % drop, and the spec (Step 5 gate 4)
    #: asks for such a drop to be *explained*, not silently allowed. The escape
    #: hatch is deliberately narrow:
    #:
    #: * it exempts **only** the ``yara-rules`` part, never any other;
    #: * it requires a non-empty reason;
    #: * the reason is recorded in the manifest's signed ``qa`` block, so a client
    #:   can see *why* the rule count fell.
    #:
    #: Empty (the default) means no exemption: the gate refuses the drop.
    qa_accept_rule_drop_reason: str = ""
    waf_rules_source: Path | None = None
    ml_model_source: Path | None = None

    log_level: str = "INFO"

    # --- resolved paths ---

    @property
    def resolved_cache_db(self) -> Path:
        return self.cache_db or (self.state_dir / "hub.db")

    @property
    def resolved_yara_rules_dir(self) -> Path:
        return self.yara_rules_dir or (self.state_dir / "yara-rules")

    @property
    def resolved_feeds_dir(self) -> Path:
        """Where feed artifacts that are not YARA rules are written (ClamAV DBs)."""
        return self.state_dir / "feeds"

    @property
    def resolved_build_root(self) -> Path:
        return self.build_root or (self.state_dir / "builds")

    @property
    def resolved_rules_dir(self) -> Path:
        """The structured rule tree the collector writes and the builder ships.

        This is the HC-2 layout (``INDEX.json`` + ``NOTICE.txt`` +
        ``<source_id>/<path>.yar``). It is separate from
        :attr:`resolved_yara_rules_dir`, which stays the legacy flat YARAify
        directory so an existing deployment keeps building unchanged.
        """
        return self.rules_dir or (self.state_dir / "rules")

    @property
    def resolved_ioc_types(self) -> tuple[str, ...]:
        """The non-hash indicator types the ``iocs`` part is allowed to carry.

        Parsed from :attr:`ioc_types`; blank values and duplicates are dropped, so
        ``"url, url"`` and ``"url"`` mean the same thing.
        """
        seen: list[str] = []
        for chunk in self.ioc_types.split(","):
            name = chunk.strip().lower()
            if name and name not in seen:
                seen.append(name)
        return tuple(seen)

    @property
    def resolved_waf_rules_source(self) -> Path:
        """The WAF rule pack to build from.

        Defaults to the copy **vendored in this repository**, so the hub server
        needs no Pillar checkout. See :data:`HUB_DATA_DIR`.
        """
        if self.waf_rules_source is not None:
            return self.waf_rules_source
        return HUB_DATA_DIR / "waf-rules.json"

    @property
    def resolved_qa_benign_corpus_dir(self) -> Path:
        """The benign corpus the QA gate scans (vendored in this repository).

        The gate's contract is this repo's own responsibility: if the corpus were
        read out of Pillar's test tree, a reorganisation there would silently
        change what the hub refuses to publish.
        """
        if self.qa_benign_corpus_dir is not None:
            return self.qa_benign_corpus_dir
        return HUB_DATA_DIR / "benign-corpus"

    def ensure_dirs(self) -> None:
        """Create the directories the hub writes to."""
        for path in (
            self.state_dir,
            self.resolved_yara_rules_dir,
            self.resolved_build_root,
        ):
            path.mkdir(parents=True, exist_ok=True)


#: Data files that ship with the hub package: the WAF rule source and the benign
#: corpus the QA gate enforces. Both are vendored rather than read from a Pillar
#: checkout -- the hub server must not have to host a Pillar working copy.
HUB_DATA_DIR: Final = Path(__file__).resolve().parent / "data"


def _secret(value: object) -> str:
    """Read a secret out of a field that may or may not still be a ``SecretStr``.

    ``BaseSettings`` guarantees a ``SecretStr`` for values it validated, but
    ``model_copy(update=...)`` -- the supported way to derive a variant of a
    settings object -- assigns **without** running validators. A collector built
    from such a copy would then hit ``AttributeError: 'str' object has no
    attribute 'get_secret_value'`` at construction time, which is a confusing
    failure a long way from its cause. Accept both shapes and keep the contract
    (this module returns a plain ``str`` to Pillar's settings, which validate it
    back into a ``SecretStr``).
    """
    if isinstance(value, SecretStr):
        return value.get_secret_value()
    if value is None:
        return ""
    return str(value)


def feed_credentials(hub: HubSettings) -> dict[str, str]:
    """The upstream credentials, for the vendored feed clients.

    The clients take plain strings (``MalwareBazaarClient(auth_key, cache, http)``)
    so there is no settings object to adapt and no Pillar settings type to import.
    """
    return {
        "malwarebazaar_auth_key": _secret(hub.malwarebazaar_auth_key),
        "otx_api_key": _secret(hub.otx_api_key),
    }


def load_hub_settings(env_file: str | Path | None = None) -> HubSettings:
    """Load hub settings, optionally from an explicit env file."""
    if env_file is not None and Path(env_file).is_file():
        return HubSettings(_env_file=str(env_file))  # type: ignore[call-arg]
    return HubSettings()
