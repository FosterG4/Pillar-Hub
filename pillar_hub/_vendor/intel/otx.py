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

#: Per-request timeout for OTX calls, deliberately much shorter than the
#: collector's 180 s default.
#:
#: OTX answers an individual pulse with 502/503/504 often enough that a full pass
#: meets several. With a 180 s timeout each of those blocks for up to three
#: minutes, so 100 pulses (5 pages x 20) can spend longer than the unit's 1800 s
#: TimeoutStartSec waiting for gateways that are never going to answer -- and the
#: pass then dies on the service timeout without ever completing. OTX answers a
#: healthy request in well under a second, so a short timeout costs nothing when
#: upstream is fine and bounds the damage when it is not.
#:
#: 10 s keeps the absolute worst case (every pulse timing out) at
#: 5 x 20 x 10 = 1000 s, inside the 1800 s unit timeout with room for the other
#: feeds. A test asserts that arithmetic so it cannot drift back over the cap.
PULSE_TIMEOUT_SECONDS = 10.0

#: Pulses requested per page and pages per pass. Together they bound a pass at
#: ~100 requests; with PULSE_TIMEOUT_SECONDS the worst case is well inside the
#: unit timeout even if every pulse fails.
PULSES_PER_PAGE = 20
PULSE_PAGES = 5

#: After this many consecutive pulse failures, stop asking for more pulses. A
#: flapping upstream should cost a bounded number of timeouts, not a whole pass.
MAX_CONSECUTIVE_PULSE_FAILURES = 5

#: Hard cap on indicator pages per pulse. ``next`` is server-supplied, so this
#: bounds the loop even if upstream returns a next link forever.
PULSE_INDICATOR_PAGES = 20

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
        self._http = http or httpx.Client(timeout=PULSE_TIMEOUT_SECONDS)
        # the client always owns its auth header, even with an injected http client
        self._http.headers["X-OTX-API-KEY"] = api_key

    def sync_subscribed_pulses(self, min_interval: int = 600, pages: int = PULSE_PAGES) -> int:
        """Sync indicators from subscribed pulses (first N pages). Returns rows upserted.

        Two failure modes are handled, both found on the first real feed load:

        1. **One bad pulse must not discard the pass.** OTX regularly answers an
           individual pulse with 502/503/504. Letting that propagate threw away
           every pulse already fetched -- the cache kept the previous run's rows.
        2. **A flapping upstream must not burn the whole pass.** The first version
           caught the per-pulse error but still requested all 100 pulses, and with
           the collector's 180 s timeout each failure blocked for minutes. The pass
           then hit the unit's 1800 s TimeoutStartSec and never completed at all,
           so collection stopped entirely rather than degrading. The timeout is now
           short (PULSE_TIMEOUT_SECONDS) and
           :data:`MAX_CONSECUTIVE_PULSE_FAILURES` consecutive failures abandon the
           pass, so a sick OTX costs seconds, not half an hour.

        Partial data with a warning is strictly better than none, and it matches the
        collector's own "continuing with stale cache" policy.
        """
        state = self._cache.sync_state().get("otx_pulses")
        if state and time.time() - state[0] < min_interval:
            log.debug("otx: skipped, fetched %.0fs ago", time.time() - state[0])
            return 0
        total = 0
        failed = 0
        consecutive = 0
        for page in range(1, pages + 1):
            resp = self._http.get(
                f"{BASE}/pulses/subscribed",
                params={"limit": PULSES_PER_PAGE, "page": page},
                timeout=PULSE_TIMEOUT_SECONDS,
            )
            resp.raise_for_status()
            results = resp.json().get("results", [])
            if not results:
                break
            for pulse in results:
                try:
                    total += self._sync_pulse_indicators(pulse["id"])
                    consecutive = 0
                except Exception as exc:  # noqa: BLE001 - one bad pulse is not fatal
                    failed += 1
                    consecutive += 1
                    log.warning(
                        "OTX: pulse %s skipped after %s: %s",
                        pulse.get("id", "?"),
                        type(exc).__name__,
                        str(exc).replace(str(self._api_key), "<redacted>"),
                    )
                    if consecutive >= MAX_CONSECUTIVE_PULSE_FAILURES:
                        log.warning(
                            "OTX: %d pulse failures in a row; abandoning this pass "
                            "instead of spending the whole unit timeout on a sick upstream",
                            consecutive,
                        )
                        self._cache.mark_synced("otx_pulses", total)
                        return total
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
        pages = 0
        # Bounded as well as timeouts: `next` comes from the server, so an
        # upstream that kept returning a next link would otherwise loop forever
        # regardless of how short each request's timeout is.
        while url and pages < PULSE_INDICATOR_PAGES:
            pages += 1
            # The timeout is passed per request, not left to the client.
            #
            # The collector injects its own shared client with
            # HTTP_TIMEOUT_SECONDS = 180, so a timeout configured on a
            # self-built client is silently discarded -- the first fix for the
            # flapping-OTX hang did exactly that and changed nothing. Passing it
            # here makes the bound hold regardless of which client is injected.
            resp = self._http.get(url, params={"limit": 100}, timeout=PULSE_TIMEOUT_SECONDS)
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
