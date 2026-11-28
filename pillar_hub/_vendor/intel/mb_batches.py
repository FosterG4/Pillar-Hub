"""MalwareBazaar hourly/daily sample batch client.

abuse.ch publishes ZIP bundles of fresh malware samples on the public datalake:

* ``https://datalake.abuse.ch/malware-bazaar/hourly/`` — one ZIP per hour
* ``https://datalake.abuse.ch/malware-bazaar/daily/``  — one ZIP per day

Archives are AES-encrypted with the password ``infected``. We never execute or
unpack them into a web-accessible path: the only thing Pillar needs is the
**hash list**, which we derive from the archive's member names (abuse.ch names
each member ``<sha256>.zip``) plus a streaming SHA-256 of each member.

This is deliberately *not* a malware store. Samples are discarded after
hashing; only indicators reach the cache.

Fair-use notes (https://abuse.ch/terms-of-use/#principles):
- free for not-for-profit use within Query/Export volume limits
- commercial use may require a Spamhaus subscription
- never use downloaded data to train AI models without written consent
"""

from __future__ import annotations

import hashlib
import io
import re
import time
import zipfile

import httpx

from pillar_hub._vendor.intel.cache import Indicator, IntelCache
from pillar_hub._vendor.logging_setup import get_logger

log = get_logger(__name__)

HOURLY_INDEX = "https://datalake.abuse.ch/malware-bazaar/hourly/"
DAILY_INDEX = "https://datalake.abuse.ch/malware-bazaar/daily/"

# abuse.ch generates the batch a few minutes after the hour.
MIN_HOURLY_INTERVAL = 60 * 60
MIN_DAILY_INTERVAL = 24 * 60 * 60

# A single hourly batch is tens of MB; refuse anything absurd.
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_MEMBERS = 50_000

# Hourly batches are "YYYY-MM-DD-HH.zip", daily ones "YYYY-MM-DD.zip".
_BATCH_RE = re.compile(r"(\d{4}-\d{2}-\d{2}(?:-\d{2})?)\.zip")
_SHA256_NAME_RE = re.compile(r"^([0-9a-fA-F]{64})")


class MalwareBazaarBatchClient:
    def __init__(self, cache: IntelCache, http: httpx.Client | None = None) -> None:
        self._cache = cache
        self._http = http or httpx.Client(timeout=300, follow_redirects=True)

    # --- index ---

    def list_batches(self, kind: str = "hourly") -> list[str]:
        """Return batch filenames from the datalake index, oldest first."""
        index = HOURLY_INDEX if kind == "hourly" else DAILY_INDEX
        resp = self._http.get(index)
        resp.raise_for_status()
        names = _BATCH_RE.findall(resp.text)
        return sorted(f"{n}.zip" for n in names)

    # --- sync ---

    def sync_hourly(self, min_interval: int = MIN_HOURLY_INTERVAL) -> int:
        """Hash the newest hourly batch. Returns indicators written."""
        return self._sync("mb_batch_hourly", "hourly", min_interval)

    def sync_daily(self, min_interval: int = MIN_DAILY_INTERVAL) -> int:
        """Hash the newest daily batch. Returns indicators written."""
        return self._sync("mb_batch_daily", "daily", min_interval)

    def _sync(self, feed: str, kind: str, min_interval: int) -> int:
        state = self._cache.sync_state().get(feed)
        if state and time.time() - state[0] < min_interval:
            log.debug("%s: skipped, fetched %.0fs ago", feed, time.time() - state[0])
            return 0

        batches = self.list_batches(kind)
        if not batches:
            log.warning("%s: no batches listed at the datalake index", feed)
            return 0

        name = batches[-1]
        base = HOURLY_INDEX if kind == "hourly" else DAILY_INDEX
        log.info("%s: fetching %s", feed, name)
        resp = self._http.get(base + name)
        resp.raise_for_status()
        payload = resp.content
        if len(payload) > MAX_ARCHIVE_BYTES:
            log.error("%s: %s exceeds the size cap, skipping", feed, name)
            return 0

        indicators = self._hash_members(payload)
        written = self._cache.upsert_many(indicators)
        self._cache.mark_synced(feed, len(indicators))
        log.info("%s: %d indicators from %s", feed, len(indicators), name)
        return written

    # --- hashing ---

    def _hash_members(self, payload: bytes) -> list[Indicator]:
        """Derive SHA-256 indicators from archive members without unpacking them."""
        indicators: list[Indicator] = []
        try:
            archive = zipfile.ZipFile(io.BytesIO(payload))
        except zipfile.BadZipFile:
            log.error("MalwareBazaar batch: not a valid ZIP")
            return indicators

        with archive:
            for count, info in enumerate(archive.infolist()):
                if count >= MAX_MEMBERS:
                    log.warning("MalwareBazaar batch: member cap reached")
                    break
                if info.is_dir():
                    continue

                # abuse.ch names members "<sha256>.zip"; trust the name when it
                # is a valid digest, otherwise hash the member ourselves.
                match = _SHA256_NAME_RE.match(info.filename.rsplit("/", 1)[-1])
                if match:
                    digest = match.group(1).lower()
                else:
                    digest = self._member_sha256(archive, info)
                    if not digest:
                        continue

                indicators.append(
                    Indicator(value=digest, itype="sha256", source="malwarebazaar")
                )
        return indicators

    @staticmethod
    def _member_sha256(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> str | None:
        """Stream a member through SHA-256. Returns None if it cannot be read."""
        hasher = hashlib.sha256()
        try:
            with archive.open(info) as fh:
                while chunk := fh.read(1024 * 1024):
                    hasher.update(chunk)
        except (RuntimeError, zipfile.BadZipFile, NotImplementedError) as exc:
            # AES-encrypted members raise RuntimeError without a password.
            log.debug("MalwareBazaar batch: cannot read %s (%s)", info.filename, exc)
            return None
        return hasher.hexdigest()
