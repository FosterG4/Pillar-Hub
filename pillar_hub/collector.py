"""Run the upstream feed syncs into the hub-local ``IntelCache``.

The hub is the only process that pulls from abuse.ch / AlienVault, so it replaces
:class:`pillar.intel.scheduler.IntelScheduler` on the client and keeps its two
rules (spec §4.2):

1. **reuse the real clients.** Every feed client is imported from ``pillar.intel``
   and constructed with the same guards ``IntelScheduler.__init__`` uses -- a
   missing credential disables only the feeds that need it, never the keyless
   ones -- and each job keeps its own minimum interval exactly as before.
2. **one conservative global rate limiter.** The hub concentrates every server's
   traffic into one process, so a burst across feeds is a real risk. A minimum gap
   between upstream requests is enforced in exactly one place
   (:class:`RateLimitedClient`), so no call path can forget it. Per-feed cadences
   stay with the clients; this is the floor underneath all of them.

Secret handling. The abuse.ch auth key travels in the URL *path*, which is why
every keyed request already goes through :func:`pillar.intel.fetch.get_scrubbed`;
the collector adds no request path of its own. ``get_scrubbed`` scrubs the
*exception*, but ``httpx`` also logs every request URL at INFO, so the shared
client raises the ``httpx`` logger to WARNING: a keyed export URL never reaches a
log record at all. The hub's redacting filter
(:class:`pillar_hub.logging.SecretRedactingFilter`) is the second layer for
anything else that renders a secret (``docs/CONTRACT.md`` §11).
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from typing import Any

import httpx
from pillar.intel.cache import IntelCache
from pillar.intel.malwarebazaar import MalwareBazaarClient
from pillar.intel.mb_batches import MalwareBazaarBatchClient
from pillar.intel.otx import OtxClient
from pillar.intel.urlhaus import UrlhausClient
from pillar.intel.yaraify import YaraifyClient

from pillar_hub.settings import HubSettings, pillar_settings

log = logging.getLogger(__name__)

#: Timeout for the feed requests. A full MalwareBazaar dump takes minutes, which
#: is why the client scheduler uses 180 s; the hub keeps the same value.
HTTP_TIMEOUT_SECONDS = 180.0

#: How long ``run_forever`` sleeps in one slice. The loop wakes on this cadence so
#: :meth:`HubCollector.stop` takes effect promptly instead of after a full cycle.
STOP_POLL_SECONDS = 5.0

#: Loggers that must never record an upstream URL: ``httpx`` logs every request
#: line at INFO, and the abuse.ch auth key is part of the URL path.
_URL_LOGGERS = ("httpx", "httpcore")


class RateLimitedClient(httpx.Client):
    """An ``httpx.Client`` that spaces its ``send()`` calls by a fixed gap.

    This is the single place the hub's global rate limiter lives. The feed clients
    take *this* client, so every request they make -- keyed or not, export or
    archive -- goes through :meth:`send`. A per-feed sleep inside the collector
    would be easy to bypass; a client wrapper cannot.

    The gap is measured from the *end* of the previous request to the start of the
    next one, so a slow download is followed by a full gap rather than an
    immediate request. Redirect hops handled inside one ``send()`` call are the
    transport's business and are not individually gated; the feed endpoints are
    fetched directly, so this is the whole upstream traffic in practice.

    The limiter is deliberately coarse -- one lock, one monotonic clock. The hub
    makes a handful of requests per cycle, so precision does not matter and a
    simple implementation is one that can be read and trusted.
    """

    def __init__(self, min_gap_seconds: float, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._min_gap_seconds = max(0.0, float(min_gap_seconds))
        self._lock = threading.Lock()
        self._last_request_finished = 0.0
        self._request_count = 0
        # Injected so tests assert the limiter without sleeping in real time.
        self.sleep: Callable[[float], None] = time.sleep

    @property
    def min_gap_seconds(self) -> float:
        """The configured minimum gap between two upstream requests."""
        return self._min_gap_seconds

    @property
    def request_count(self) -> int:
        """How many requests this client has actually sent."""
        return self._request_count

    def send(
        self,
        request: httpx.Request,
        *,
        stream: bool = False,
        auth: Any = httpx.USE_CLIENT_DEFAULT,
        follow_redirects: Any = httpx.USE_CLIENT_DEFAULT,
    ) -> httpx.Response:
        """Wait for the rate-limit gap, then send."""
        with self._lock:
            if self._min_gap_seconds > 0.0 and self._last_request_finished > 0.0:
                remaining = self._min_gap_seconds - (
                    time.monotonic() - self._last_request_finished
                )
                if remaining > 0.0:
                    log.debug("rate limiter: waiting %.2fs before the next request", remaining)
                    self.sleep(remaining)
            self._request_count += 1
            try:
                return super().send(
                    request,
                    stream=stream,
                    auth=auth,
                    follow_redirects=follow_redirects,
                )
            finally:
                self._last_request_finished = time.monotonic()


class HubCollector:
    """Run every enabled feed once, on a schedule, into one shared cache."""

    def __init__(
        self,
        settings: HubSettings,
        cache: IntelCache,
        http: httpx.Client | None = None,
    ) -> None:
        self.settings = settings
        self.cache = cache
        self._stop = threading.Event()
        self._pillar = pillar_settings(settings)

        # Mirror IntelScheduler.__init__: one http client for every feed, and a
        # missing key disables only the feeds that need it. The keyless YARAify
        # pack must keep syncing even when no credential is configured.
        self.http = http if http is not None else self._make_http_client()

        auth_key = self._pillar.malwarebazaar_auth_key.get_secret_value()
        otx_key = self._pillar.otx_api_key.get_secret_value()

        self.mb: MalwareBazaarClient | None = None
        if auth_key:
            self.mb = MalwareBazaarClient(auth_key, cache, self.http)
        else:
            log.warning("MalwareBazaar auth key not set; hash feeds disabled")

        self.otx: OtxClient | None = None
        if otx_key:
            self.otx = OtxClient(otx_key, cache, self.http)
        else:
            log.warning("OTX API key not set; pulse sync disabled")

        self.yaraify: YaraifyClient | None = None
        if self._pillar.yaraify_enabled:
            self.yaraify = YaraifyClient(
                cache, self._pillar.resolved_yara_rules_dir, self.http
            )

        self.urlhaus: UrlhausClient | None = None
        if self._pillar.urlhaus_enabled and auth_key:
            self.urlhaus = UrlhausClient(
                auth_key, cache, self._pillar.resolved_feeds_dir, self.http
            )

        # Samples stay hash-only and are discarded by the client; only enable this
        # when the fair-use terms allow it (spec §4.2), so it defaults to off.
        self.mb_batches: MalwareBazaarBatchClient | None = None
        if self._pillar.mb_batches_enabled:
            self.mb_batches = MalwareBazaarBatchClient(cache, self.http)

    def _make_http_client(self) -> httpx.Client:
        """Build the shared client, with the one global rate limiter attached."""
        for name in _URL_LOGGERS:
            # A URL log line would carry the abuse.ch key in its path.
            logging.getLogger(name).setLevel(logging.WARNING)
        return RateLimitedClient(
            self.settings.upstream_min_gap_seconds,
            timeout=HTTP_TIMEOUT_SECONDS,
            follow_redirects=True,
        )

    # ------------------------------------------------------------------
    # jobs
    # ------------------------------------------------------------------

    def _jobs(self) -> list[tuple[str, Callable[[], int]]]:
        """``(feed name, callable)`` for every enabled feed.

        The per-feed minimum intervals are the same ones ``IntelScheduler`` wires
        in, read from the adapted pillar settings rather than hardcoded here.
        """
        jobs: list[tuple[str, Callable[[], int]]] = []
        if self.mb is not None:
            mb = self.mb
            recent_interval = self._pillar.mb_recent_interval_minutes * 60
            full_interval = self._pillar.mb_full_interval_hours * 3600
            jobs.append(
                ("mb_recent", lambda: mb.sync_recent(min_interval=recent_interval))
            )
            jobs.append(("mb_full", lambda: mb.sync_full(min_interval=full_interval)))
        if self.otx is not None:
            otx = self.otx
            otx_interval = self._pillar.otx_interval_minutes * 60
            jobs.append(
                ("otx", lambda: otx.sync_subscribed_pulses(min_interval=otx_interval))
            )
        if self.yaraify is not None:
            yaraify = self.yaraify
            yaraify_interval = self._pillar.yaraify_interval_minutes * 60
            jobs.append(
                ("yaraify_rules", lambda: yaraify.sync_rules(min_interval=yaraify_interval))
            )
        if self.urlhaus is not None:
            urlhaus = self.urlhaus
            urlhaus_interval = self._pillar.urlhaus_interval_minutes * 60
            jobs.append(
                ("urlhaus_urls", lambda: urlhaus.sync_urls(min_interval=urlhaus_interval))
            )
        if self.mb_batches is not None:
            batches = self.mb_batches
            if self._pillar.mb_batches_kind == "daily":
                jobs.append(("mb_batch_daily", lambda: batches.sync_daily()))
            else:
                jobs.append(("mb_batch_hourly", lambda: batches.sync_hourly()))
        return jobs

    # ------------------------------------------------------------------
    # lifecycle
    # ------------------------------------------------------------------

    def sync_once(self) -> dict[str, int]:
        """Run every enabled feed once; ``{feed: items}``, ``-1`` when it failed.

        Never raises: one dead upstream must not stop the other feeds, and the
        last good cache contents stay usable for the next build.
        """
        results: dict[str, int] = {}
        for name, job in self._jobs():
            if self._stop.is_set():
                # Report 0 (skipped) rather than -1 (failed): nothing went wrong.
                log.info("collector stopping; %s not run this pass", name)
                results[name] = 0
                continue
            try:
                results[name] = int(job())
            except Exception:  # noqa: BLE001 - a feed failure is data, not a crash
                log.exception("feed sync failed: %s (continuing with stale cache)", name)
                results[name] = -1
        return results

    def run_forever(self) -> None:
        """Collect on ``settings.collect_interval_seconds`` until :meth:`stop`."""
        interval = max(1, int(self.settings.collect_interval_seconds))
        log.info("hub collector started (interval %ds)", interval)
        try:
            while not self._stop.is_set():
                self.sync_once()
                self._wait(interval)
        finally:
            log.info("hub collector stopped")

    def _wait(self, seconds: float) -> None:
        """Sleep ``seconds`` in slices so :meth:`stop` is honoured promptly."""
        deadline = time.monotonic() + seconds
        while not self._stop.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            self._stop.wait(min(STOP_POLL_SECONDS, remaining))

    def stop(self) -> None:
        """Ask ``run_forever`` (and any in-flight pass) to stop."""
        self._stop.set()
