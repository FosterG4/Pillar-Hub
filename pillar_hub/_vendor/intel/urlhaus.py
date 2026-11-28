"""URLhaus feed client.

URLhaus (abuse.ch) publishes malware-distribution URLs. Pillar uses the CSV
export, which is the only dataset reachable without a login:

    https://urlhaus-api.abuse.ch/v2/files/exports/<AUTH_KEY>/recent.csv

The CSV has a ``#`` comment banner, then one quoted row per URL:

    "id","dateadded","url","url_status","last_online","threat","tags",
    "urlhaus_link","reporter"

``url_status`` is ``online`` or ``offline``. Only ``online`` URLs are actively
serving a payload, so those are what a blocklist should contain; the rest are
kept as indicators but flagged in ``source_ref``.

The older ``urlhaus.abuse.ch/downloads/*`` paths all return **410 Gone** — the
service moved to ``urlhaus-api.abuse.ch`` with the same key-in-path scheme as
the MalwareBazaar exports.

Fair-use notes (https://abuse.ch/terms-of-use/#principles):
- free for not-for-profit use within Query/Export volume limits
- commercial use may require a Spamhaus subscription
- never use downloaded data to train AI models without written consent
"""

from __future__ import annotations

import csv
import hashlib
import io
import time
from pathlib import Path

import httpx

from pillar_hub._vendor.intel.cache import Indicator, IntelCache
from pillar_hub._vendor.intel.fetch import get_scrubbed
from pillar_hub._vendor.logging_setup import get_logger

log = get_logger(__name__)

EXPORT_BASE = "https://urlhaus-api.abuse.ch/v2/files/exports"

# URLhaus regenerates the export every 5 minutes; do not fetch more often.
MIN_INTERVAL = 5 * 60

#: The export is ~10 MB; refuse anything absurd.
MAX_PAYLOAD_BYTES = 256 * 1024 * 1024


class UrlhausClient:
    def __init__(
        self,
        auth_key: str,
        cache: IntelCache,
        out_dir: Path,
        http: httpx.Client | None = None,
    ) -> None:
        if not auth_key:
            raise ValueError("URLhaus auth key is required (PILLAR_MALWAREBAZAAR_AUTH_KEY)")
        self._auth_key = auth_key
        self._cache = cache
        self._out_dir = out_dir
        self._http = http or httpx.Client(timeout=300, follow_redirects=True)

    def _export_url(self) -> str:
        return f"{EXPORT_BASE}/{self._auth_key}/recent.csv"

    def sync_urls(self, min_interval: int = MIN_INTERVAL) -> int:
        """Download the URL export and cache the URLs. Returns indicators written."""
        state = self._cache.sync_state().get("urlhaus_urls")
        if state and time.time() - state[0] < min_interval:
            log.debug("urlhaus: skipped, fetched %.0fs ago", time.time() - state[0])
            return 0

        log.info("URLhaus: fetching recent.csv")
        resp = get_scrubbed(self._http, self._export_url(), self._auth_key)
        payload = resp.content
        if len(payload) > MAX_PAYLOAD_BYTES:
            log.error("URLhaus: export exceeds the size cap, skipping")
            return 0

        self._out_dir.mkdir(parents=True, exist_ok=True)
        target = self._out_dir / "urlhaus-recent.csv"
        target.write_bytes(payload)

        indicators, online = self._parse(payload)
        written = self._cache.upsert_many(indicators)
        self._cache.record_feed_file(
            feed="urlhaus_urls",
            path=str(target),
            sha256=hashlib.sha256(payload).hexdigest(),
            size=len(payload),
            items=len(indicators),
        )
        log.info(
            "URLhaus: %d URLs cached (%d online) -> %s", len(indicators), online, target
        )
        return written

    @staticmethod
    def _parse(payload: bytes) -> tuple[list[Indicator], int]:
        """Parse the CSV export. Returns (indicators, online_count)."""
        text = payload.decode("utf-8", errors="replace")
        body = "\n".join(line for line in text.splitlines() if not line.startswith("#"))
        indicators: list[Indicator] = []
        online = 0

        for row in csv.reader(io.StringIO(body)):
            if len(row) < 4:
                continue
            url = row[2].strip()
            status = row[3].strip().lower()
            if not url or not url.startswith(("http://", "https://")):
                continue
            if status == "online":
                online += 1
            indicators.append(
                Indicator(
                    value=url,
                    itype="url",
                    source="urlhaus",
                    source_ref=status or None,
                )
            )
        return indicators, online
