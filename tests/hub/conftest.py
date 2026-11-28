"""Shared fixtures for the hub test suite.

Every fixture works entirely inside ``tmp_path``: the hub talks to upstream feeds
over the network in production, so a unit test that reached out would be both
slow and non-reproducible (``docs/CONTRACT.md`` §10). Nothing here depends on
symbols defined by a particular agent's test module -- another agent's tests
import these too -- so the fixtures only build real hub objects (settings, an
``IntelCache``, a builder) and never touch the network or the real web root.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from pathlib import Path

import pytest

from pillar_hub._vendor.intel.cache import Indicator, IntelCache
from pillar_hub.settings import HubSettings

#: A syntactically valid rule pack used when a test needs a small, known pack
#: instead of the shipped ``builtin.json``.
SAMPLE_PACK: dict[str, object] = {
    "name": "test-pack",
    "version": "1.0.0",
    "rules": [
        {
            "id": "TEST-SQLI",
            "severity": "high",
            "action": "block",
            "targets": ["GET", "POST"],
            "pattern": "union\\s+select",
            "flags": "i",
            "description": "test SQL injection rule",
            "tags": ["sqli"],
        },
        {
            "id": "TEST-UA",
            "severity": "medium",
            "action": "log",
            "targets": ["UA"],
            "pattern": "bad-bot",
            "flags": "",
            "description": "test user-agent rule",
            "tags": ["recon"],
        },
    ],
}

#: A fake credential with no chance of resembling a real one (AGENTS.md).
FAKE_TOKEN = "test-token-not-a-real-credential-0000"


def sha256_hex(value: str) -> str:
    """A deterministic 64-hex string, for building fake hash lists."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def write_rule_pack(path: Path, pack: dict[str, object] | None = None) -> Path:
    """Write a rule pack JSON file and return its path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(pack or SAMPLE_PACK), encoding="utf-8")
    return path


@pytest.fixture()
def hub_settings(tmp_path: Path) -> HubSettings:
    """Fully isolated hub settings rooted in ``tmp_path``.

    The web root, state dir and build root all live under the temporary
    directory, so a test can never write into a real deployment. ``_env_file=None``
    stops the developer's own ``.env`` from leaking into an assertion.
    """
    settings = HubSettings(
        state_dir=tmp_path / "state",
        web_root=tmp_path / "www",
        build_root=tmp_path / "builds",
        _env_file=None,
    )
    settings.ensure_dirs()
    return settings


@pytest.fixture()
def empty_cache(hub_settings: HubSettings) -> Iterator[IntelCache]:
    """An ``IntelCache`` in the temp state dir with no indicators."""
    cache = IntelCache(hub_settings.resolved_cache_db)
    try:
        yield cache
    finally:
        cache.close()


@pytest.fixture()
def populated_cache(empty_cache: IntelCache) -> IntelCache:
    """A cache with a small, deterministic mix of hashes and IOCs.

    Two sources are used so a test can prove provenance survives the builder
    instead of every row being relabelled to one feed (spec §3.2).
    """
    cache = empty_cache
    cache.upsert_many(
        [
            Indicator(
                value=sha256_hex(f"malware-sample-{index}"),
                itype="sha256",
                source="malwarebazaar",
                source_ref=f"sample-{index}",
            )
            for index in range(8)
        ]
    )
    cache.upsert_many(
        [
            Indicator(
                value=f"10.0.0.{index}",
                itype="ipv4",
                source="otx",
                source_ref=f"pulse-{index}",
            )
            for index in (1, 2, 3)
        ]
    )
    cache.upsert_many(
        [
            Indicator(
                value=f"evil-{index}.example",
                itype="domain",
                source="urlhaus",
                source_ref=None,
            )
            for index in (1, 2)
        ]
    )
    cache.upsert_many(
        [
            Indicator(
                value=sha256_hex("sha1-slot"),
                itype="sha1",
                source="malwarebazaar",
            )
        ]
    )
    cache.mark_synced("malwarebazaar", 8)
    cache.mark_synced("otx", 3)
    cache.mark_synced("urlhaus", 2)
    return cache


@pytest.fixture()
def waf_source(tmp_path: Path) -> Path:
    """A small, known WAF rule source (not the shipped builtin.json)."""
    return write_rule_pack(tmp_path / "waf-rules.json")


@pytest.fixture()
def yara_rules_dir(tmp_path: Path) -> Path:
    """A directory with one valid YARA rule file."""
    rules = tmp_path / "yara-rules"
    rules.mkdir()
    (rules / "test_rule.yar").write_text(
        """
rule Test_Hello_World
{
    meta:
        description = "test rule that never matches a benign corpus file"
    strings:
        $a = "pillar-qa-selftest-token-not-present-in-the-corpus"
    condition:
        $a
}
""".lstrip(),
        encoding="utf-8",
    )
    return rules
