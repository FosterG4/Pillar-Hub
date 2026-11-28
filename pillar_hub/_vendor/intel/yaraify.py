"""YARAify / YARAhub rule pack client.

Downloads the public YARA rule bundle that abuse.ch regenerates every 5
minutes. Only rules whose author set ``yarahub_rule_sharing_tlp = TLP:WHITE``
are included in the bundle, so the pack is safe to redistribute internally.

The bundle is a ZIP of ``.yar`` files. We extract it into a rules directory
that :class:`pillar.scanner.yara_engine.YaraEngine` compiles at startup.

Fair-use notes (https://abuse.ch/terms-of-use/#principles):
- free for not-for-profit use within Query/Export volume limits
- commercial use may require a Spamhaus subscription
- never use downloaded data to train AI models without written consent
"""

from __future__ import annotations

import hashlib
import io
import time
import zipfile
from pathlib import Path

import httpx

from pillar_hub._vendor.intel.cache import IntelCache
from pillar_hub._vendor.logging_setup import get_logger

log = get_logger(__name__)

# The documented /download/ path now serves the HTML API page; the real
# bundle lives under /yarahub/.
RULES_ZIP_URL = "https://yaraify.abuse.ch/yarahub/yaraify-rules.zip"

# abuse.ch regenerates the bundle every 5 minutes; do not fetch more often.
MIN_INTERVAL = 5 * 60

# Guard against a hostile/oversized archive.
MAX_UNCOMPRESSED_BYTES = 256 * 1024 * 1024
MAX_RULES = 20_000


class YaraifyClient:
    def __init__(
        self,
        cache: IntelCache,
        rules_dir: Path,
        http: httpx.Client | None = None,
    ) -> None:
        self._cache = cache
        self._rules_dir = rules_dir
        self._http = http or httpx.Client(timeout=180, follow_redirects=True)

    def sync_rules(self, min_interval: int = MIN_INTERVAL) -> int:
        """Download and extract the rule bundle. Returns the number of rules written."""
        state = self._cache.sync_state().get("yaraify_rules")
        if state and time.time() - state[0] < min_interval:
            log.debug("yaraify: skipped, fetched %.0fs ago", time.time() - state[0])
            return 0

        log.info("YARAify: fetching rule bundle")
        resp = self._http.get(RULES_ZIP_URL)
        resp.raise_for_status()
        payload = resp.content

        written = self._extract(payload)
        self._cache.record_feed_file(
            feed="yaraify_rules",
            path=str(self._rules_dir),
            sha256=hashlib.sha256(payload).hexdigest(),
            size=len(payload),
            items=written,
        )
        log.info("YARAify: %d rules written to %s", written, self._rules_dir)
        return written

    def _extract(self, payload: bytes) -> int:
        """Extract .yar/.yara members into the rules dir. Returns files written."""
        self._rules_dir.mkdir(parents=True, exist_ok=True)
        written = 0
        total = 0

        try:
            archive = zipfile.ZipFile(io.BytesIO(payload))
        except zipfile.BadZipFile:
            log.error("YARAify: downloaded bundle is not a valid ZIP")
            return 0

        with archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                name = Path(info.filename).name
                if not name.lower().endswith((".yar", ".yara")):
                    continue
                if written >= MAX_RULES:
                    log.warning("YARAify: rule cap %d reached, stopping", MAX_RULES)
                    break
                total += info.file_size
                if total > MAX_UNCOMPRESSED_BYTES:
                    log.warning("YARAify: uncompressed size cap reached, stopping")
                    break

                # Flatten the archive: rule names are unique in YARAhub, and a
                # flat directory keeps the YaraEngine glob simple.
                target = self._rules_dir / name
                try:
                    data = archive.read(info)
                except (zipfile.BadZipFile, RuntimeError) as exc:
                    log.debug("YARAify: skipping %s (%s)", name, exc)
                    continue
                target.write_bytes(data)
                written += 1

        return written
