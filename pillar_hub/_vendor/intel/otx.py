"""AlienVault OTX feed client.

Syncs indicators from subscribed pulses using the free OTX API
(https://otx.alienvault.com/api). Incremental via modified_since.
"""

from __future__ import annotations

import time

import httpx

from pillar_hub._vendor.intel.cache import Indicator, IntelCache
from pillar_hub._vendor.logging_setup import get_logger

log = get_logger(__name__)

BASE = "https://otx.alienvault.com/api/v1"

_HASH_TYPES = {
    "FileHash-SHA256": "sha256",
    "FileHash-SHA1": "sha1",
    "FileHash-MD5": "md5",
}
_IOC_TYPES = {
    "IPv4": "ipv4",
    "domain": "domain",
    "hostname": "hostname",
    "URL": "url",
}


class OtxClient:
    def __init__(self, api_key: str, cache: IntelCache, http: httpx.Client | None = None) -> None:
        if not api_key:
            raise ValueError("OTX API key is required (PILLAR_OTX_API_KEY)")
        self._api_key = api_key
        self._cache = cache
        self._http = http or httpx.Client(timeout=60)
        # the client always owns its auth header, even with an injected http client
        self._http.headers["X-OTX-API-KEY"] = api_key

    def sync_subscribed_pulses(self, min_interval: int = 600, pages: int = 5) -> int:
        """Sync indicators from subscribed pulses (first N pages). Returns rows upserted.

        Per-pulse failures are caught and skipped rather than propagated. OTX
        regularly answers an individual pulse with 502/503/504, and letting one of
        those abort the whole run threw away every pulse already fetched: on the
        first real feed load a single 502 after 88 s discarded the entire OTX pass
        and left the cache with the previous run's rows only. Partial data with a
        warning is strictly better than no data, and it matches the collector's
        own "continuing with stale cache" policy.
        """
        state = self._cache.sync_state().get("otx_pulses")
        if state and time.time() - state[0] < min_interval:
            log.debug("otx: skipped, fetched %.0fs ago", time.time() - state[0])
            return 0
        total = 0
        failed = 0
        for page in range(1, pages + 1):
            resp = self._http.get(
                f"{BASE}/pulses/subscribed",
                params={"limit": 20, "page": page},
            )
            resp.raise_for_status()
            results = resp.json().get("results", [])
            if not results:
                break
            for pulse in results:
                try:
                    total += self._sync_pulse_indicators(pulse["id"])
                except Exception as exc:  # noqa: BLE001 - one bad pulse is not fatal
                    failed += 1
                    log.warning(
                        "OTX: pulse %s skipped after %s: %s",
                        pulse.get("id", "?"),
                        type(exc).__name__,
                        str(exc).replace(str(self._api_key), "<redacted>"),
                    )
        self._cache.mark_synced("otx_pulses", total)
        if failed:
            log.warning(
                "OTX: %d indicators from subscribed pulses (%d pulses skipped)",
                total,
                failed,
            )
        else:
            log.info("OTX: %d indicators synced from subscribed pulses", total)
        return total

    def _sync_pulse_indicators(self, pulse_id: str) -> int:
        indicators: list[Indicator] = []
        url = f"{BASE}/pulses/{pulse_id}/indicators"
        while url:
            resp = self._http.get(url, params={"limit": 100})
            resp.raise_for_status()
            data = resp.json()
            for item in data.get("results", []):
                mapped = _HASH_TYPES.get(item["type"]) or _IOC_TYPES.get(item["type"])
                if mapped:
                    indicators.append(
                        Indicator(
                            value=item["indicator"].strip().lower(),
                            itype=mapped,
                            source="otx",
                            source_ref=pulse_id,
                        )
                    )
            url = data.get("next")
        return self._cache.upsert_many(indicators)

    def indicator_general(self, itype: str, indicator: str) -> dict | None:
        """On-demand reputation lookup for a single indicator."""
        resp = self._http.get(f"{BASE}/indicators/{itype}/{indicator}/general")
        resp.raise_for_status()
        return resp.json()
