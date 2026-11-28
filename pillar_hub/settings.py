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
from typing import Literal

from pillar.config import Settings as PillarSettings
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
    yaraify_enabled: bool = True
    urlhaus_enabled: bool = True
    mb_batches_enabled: bool = False
    mb_batches_kind: Literal["hourly", "daily"] = "hourly"

    # --- signing ---
    signing_key: Path | None = None
    public_keys: str = ""

    # --- QA gate ---
    qa_benign_corpus_dir: Path | None = None
    qa_max_skipped_rule_ratio: float = Field(default=0.10, ge=0.0, le=1.0)
    qa_max_item_drop_ratio: float = Field(default=0.25, ge=0.0, le=1.0)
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
    def resolved_build_root(self) -> Path:
        return self.build_root or (self.state_dir / "builds")

    @property
    def resolved_waf_rules_source(self) -> Path:
        """The WAF rule pack to build from.

        Defaults to the pack shipped with the **installed** Pillar package, not
        a path hardcoded into this repo: the hub runs on its own server, where
        Pillar is installed at a released tag (``pip install -e /opt/pillar-src``)
        and there is no ``D:\\project\\Pillar`` checkout to point at.
        """
        if self.waf_rules_source is not None:
            return self.waf_rules_source
        return pillar_data_root() / "waf" / "rules" / "builtin.json"

    @property
    def resolved_qa_benign_corpus_dir(self) -> Path:
        """The benign corpus the QA gate scans. Ships with the Pillar package."""
        if self.qa_benign_corpus_dir is not None:
            return self.qa_benign_corpus_dir
        return pillar_data_root() / "tests" / "corpus" / "benign"

    def ensure_dirs(self) -> None:
        """Create the directories the hub writes to."""
        for path in (
            self.state_dir,
            self.resolved_yara_rules_dir,
            self.resolved_build_root,
        ):
            path.mkdir(parents=True, exist_ok=True)


def pillar_data_root() -> Path:
    """Repository root of the installed ``pillar`` package.

    The hub reads data files that live beside the package rather than inside it
    (``waf/rules/builtin.json``, ``tests/corpus/benign/``). Resolving them
    relative to the installed package keeps the hub working whether Pillar is
    installed editable from a checkout or from a wheel in a fixed prefix.

    Raises:
        RuntimeError: when the package cannot be imported at all, which is a
            deployment error worth failing loudly on.
    """
    try:
        import pillar as _pillar
    except ImportError as exc:  # pragma: no cover - deployment error
        raise RuntimeError(
            "the pillar package is not installed; the hub needs it for the feed "
            "clients, the YARA engine and the WAF rules. Install it with "
            "`pip install -e /path/to/Pillar`."
        ) from exc
    return Path(_pillar.__file__).resolve().parent.parent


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


def pillar_settings(hub: HubSettings) -> PillarSettings:
    """Adapt hub settings to the ``pillar`` settings the feed clients expect.

    Only the fields the upstream clients actually read are mapped; nothing
    client-only (API, watcher, remediation) is invented here.
    """
    return PillarSettings(
        malwarebazaar_auth_key=_secret(hub.malwarebazaar_auth_key),
        otx_api_key=_secret(hub.otx_api_key),
        state_dir=hub.state_dir,
        yara_rules_dir=hub.resolved_yara_rules_dir,
        mb_batches_enabled=hub.mb_batches_enabled,
        mb_batches_kind=hub.mb_batches_kind,
        yaraify_enabled=hub.yaraify_enabled,
        urlhaus_enabled=hub.urlhaus_enabled,
        _env_file=None,  # type: ignore[call-arg]
    )


def load_hub_settings(env_file: str | Path | None = None) -> HubSettings:
    """Load hub settings, optionally from an explicit env file."""
    if env_file is not None and Path(env_file).is_file():
        return HubSettings(_env_file=str(env_file))  # type: ignore[call-arg]
    return HubSettings()
