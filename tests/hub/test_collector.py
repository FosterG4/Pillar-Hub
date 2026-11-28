"""Collector tests: client construction, the shared rate limiter, and secrecy.

Everything here is offline. Feed HTTP is replaced with an ``httpx`` mock transport,
so no test opens a socket, and the credentials used are obviously fake placeholders
("test-key-not-a-real-credential"), never anything that looks like a live key.

Two properties get the most attention, because both are security claims rather than
behaviour claims:

* **a key never reaches a log record.** The abuse.ch auth key travels in the URL
  *path*, so a failed request is the natural place for it to leak. The test drives a
  real failure through the real client, captures every log record, and asserts the
  key is absent from the rendered output.
* **one rate limiter, in one place.** The limiter is asserted on the client wrapper
  that every feed shares, not on a sleep inside the collector body.

Fixtures are local by design: this file must run without ``tests/hub/conftest.py``
(another agent writes that concurrently).
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from pillar_hub._vendor.intel.cache import IntelCache
from pillar_hub.collector import (
    HTTP_TIMEOUT_SECONDS,
    STOP_POLL_SECONDS,
    HubCollector,
    RateLimitedClient,
)
from pillar_hub.logging import SecretRedactingFilter, setup_hub_logging
from pillar_hub.settings import HubSettings

#: Obvious fake, but shaped like a real key so a scrubber has something to find.
FAKE_MB_KEY = "test-key-not-a-real-credential"
FAKE_OTX_KEY = "test-otx-key-not-a-real-credential"

#: A minimal MalwareBazaar export body (headerless, as the real export is).
MB_EXPORT = (
    '"2026-11-28 09:00:00",'
    '"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",'
    '"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",reporter\n'
)


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def cache(tmp_path: Path) -> IntelCache:
    """A throwaway SQLite intel cache."""
    instance = IntelCache(tmp_path / "hub.db")
    try:
        yield instance  # type: ignore[misc]
    finally:
        instance.close()


@pytest.fixture
def settings(tmp_path: Path) -> HubSettings:
    """Hub settings wired to temp dirs, with no credentials and no network use.

    ``yaraify_enabled`` is set explicitly here. The upstream YARAify pack is **off
    by default** now (``docs/collector-audit.md`` §4.1), but the tests in this
    module are about collector behaviour -- feed gating, the shared rate limiter,
    failure containment, log redaction -- and several of them need a fourth feed
    that exists without a credential. ``test_yaraify_is_off_by_default`` is the
    one test that pins the default, and it builds its own settings.
    """
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    return HubSettings(
        state_dir=state_dir,
        web_root=tmp_path / "web",
        collect_interval_seconds=60,
        upstream_min_gap_seconds=2.0,
        log_level="DEBUG",
        yaraify_enabled=True,
    )


def _mock_client(
    handler: Any, gap: float = 0.0, *, base: httpx.Client | None = None
) -> httpx.Client:
    """An httpx client whose transport is a mock (never touches the network).

    When ``base`` is a :class:`RateLimitedClient`, its rate limiter is what the test
    exercises; the transport only supplies canned responses.

    ``trust_env=False`` is load-bearing. httpx mounts a proxy transport from
    ``HTTP_PROXY``/``HTTPS_PROXY`` at construction, and that mount takes priority
    over an ``_transport`` assigned afterwards -- so on a machine with a proxy set,
    these tests tried to reach the real network through it and failed. A unit test
    that depends on the developer's shell environment is not a unit test; a proxy
    in the environment must never change the result.
    """
    transport = httpx.MockTransport(handler)
    if isinstance(base, RateLimitedClient):
        # trust_env cannot be changed after construction (httpx exposes it as a
        # read-only property); the client is built with trust_env=False instead.
        base._transport = transport
        return base
    return httpx.Client(transport=transport, timeout=HTTP_TIMEOUT_SECONDS, trust_env=False)


def _collector(
    settings: HubSettings, cache: IntelCache, http: httpx.Client
) -> HubCollector:
    return HubCollector(settings, cache, http=http)


# ---------------------------------------------------------------------------
# construction: mirrors IntelScheduler.__init__
# ---------------------------------------------------------------------------


def test_missing_keys_disable_only_the_keyed_feeds(
    settings: HubSettings, cache: IntelCache
) -> None:
    """No credentials: the keyless YARAify feed must still be constructible."""
    # YARAify is now OFF by default (docs/collector-audit.md §4.1: it was 61.4 %
    # of the published snapshot and Windows-PE oriented). Opt in explicitly here,
    # because what this test protects is that a KEYLESS feed survives when no
    # credential is configured -- not the default itself.
    settings = settings.model_copy(update={"yaraify_enabled": True})
    collector = _collector(settings, cache, _mock_client(lambda request: httpx.Response(200)))

    assert collector.mb is None
    assert collector.otx is None
    assert collector.urlhaus is None
    assert collector.mb_batches is None
    assert collector.yaraify is not None


def test_yaraify_is_off_by_default(tmp_path: Path, cache: IntelCache) -> None:
    """The upstream YARAify pack does not ship in the default build.

    Rationale and numbers: ``docs/collector-audit.md`` §4.1 — it was 61.4 % of the
    live snapshot and it is Windows-PE oriented. The escape hatch is the setting,
    so an operator can opt back in without a code change. This test builds its own
    settings because the module fixture opts in explicitly.
    """
    state_dir = tmp_path / "default-state"
    state_dir.mkdir()
    fresh = HubSettings(state_dir=state_dir, web_root=tmp_path / "default-web")
    assert fresh.yaraify_enabled is False

    collector = _collector(fresh, cache, _mock_client(lambda request: httpx.Response(200)))
    assert collector.yaraify is None
    assert "yaraify_rules" not in [name for name, _ in collector._jobs()]

    opted_in = fresh.model_copy(update={"yaraify_enabled": True})
    assert (
        _collector(opted_in, cache, _mock_client(lambda r: httpx.Response(200))).yaraify
        is not None
    )


def test_keys_enable_their_feeds(
    settings: HubSettings, cache: IntelCache
) -> None:
    settings = settings.model_copy(
        update={
            "malwarebazaar_auth_key": SecretStr(FAKE_MB_KEY),
            "otx_api_key": SecretStr(FAKE_OTX_KEY),
        }
    )
    collector = _collector(settings, cache, _mock_client(lambda request: httpx.Response(200)))

    assert collector.mb is not None
    assert collector.otx is not None
    # URLhaus reuses the abuse.ch key.
    assert collector.urlhaus is not None
    assert collector.yaraify is not None


def test_urlhaus_needs_the_abuse_ch_key(
    settings: HubSettings, cache: IntelCache
) -> None:
    """URLhaus shares the abuse.ch key: no key means no URLhaus, not a crash."""
    settings = settings.model_copy(update={"otx_api_key": SecretStr(FAKE_OTX_KEY)})
    collector = _collector(settings, cache, _mock_client(lambda request: httpx.Response(200)))

    assert collector.otx is not None
    assert collector.urlhaus is None


def test_disabled_feeds_can_be_switched_off(
    settings: HubSettings, cache: IntelCache
) -> None:
    settings = settings.model_copy(update={"yaraify_enabled": False, "urlhaus_enabled": False})
    collector = _collector(settings, cache, _mock_client(lambda request: httpx.Response(200)))

    assert collector.yaraify is None
    assert collector.urlhaus is None


def test_mb_batches_are_off_by_default_and_opt_in(
    settings: HubSettings, cache: IntelCache
) -> None:
    """Hash-only sample batches stay disabled unless explicitly asked for."""
    http = _mock_client(lambda request: httpx.Response(200))
    assert _collector(settings, cache, http).mb_batches is None

    enabled = settings.model_copy(update={"mb_batches_enabled": True})
    assert _collector(enabled, cache, http).mb_batches is not None


def test_job_list_names_every_enabled_feed(
    settings: HubSettings, cache: IntelCache
) -> None:
    settings = settings.model_copy(
        update={
            "malwarebazaar_auth_key": SecretStr(FAKE_MB_KEY),
            "otx_api_key": SecretStr(FAKE_OTX_KEY),
        }
    )
    collector = _collector(settings, cache, _mock_client(lambda request: httpx.Response(200)))

    names = [name for name, _ in collector._jobs()]

    assert names == [
        "mb_recent",
        "mb_full",
        "otx",
        "yaraify_rules",
        "urlhaus_urls",
    ]


def test_no_jobs_without_any_feed(
    settings: HubSettings, cache: IntelCache
) -> None:
    settings = settings.model_copy(update={"yaraify_enabled": False, "urlhaus_enabled": False})
    collector = _collector(settings, cache, _mock_client(lambda request: httpx.Response(200)))

    assert collector._jobs() == []
    assert collector.sync_once() == {}


# ---------------------------------------------------------------------------
# the shared rate limiter
# ---------------------------------------------------------------------------


def test_rate_limiter_spaces_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two back-to-back requests must be separated by at least the configured gap."""
    calls = RateLimitedClient(2.0, trust_env=False)
    calls._transport = httpx.MockTransport(lambda request: httpx.Response(200))

    # A controllable monotonic clock: the first send records t=0, the second starts
    # at t=0.5 (only half the 2 s gap has passed) and must therefore wait 1.5 s.
    now = {"t": 0.0}
    monkeypatch.setattr("pillar_hub.collector.time.monotonic", lambda: now["t"])
    slept: list[float] = []
    calls.sleep = slept.append  # type: ignore[method-assign]

    calls.get("https://example.invalid/one")
    now["t"] = 0.5
    calls.get("https://example.invalid/two")

    assert len(slept) == 1, "the second request was not delayed"
    assert slept[0] == pytest.approx(1.5)
    assert calls.request_count == 2


def test_rate_limiter_does_not_wait_once_the_gap_has_passed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A request that arrives after the gap is not delayed at all."""
    calls = RateLimitedClient(2.0, trust_env=False)
    calls._transport = httpx.MockTransport(lambda request: httpx.Response(200))

    now = {"t": 0.0}
    monkeypatch.setattr("pillar_hub.collector.time.monotonic", lambda: now["t"])
    slept: list[float] = []
    calls.sleep = slept.append  # type: ignore[method-assign]

    calls.get("https://example.invalid/one")
    now["t"] = 10.0
    calls.get("https://example.invalid/two")

    assert slept == []


def test_rate_limiter_does_not_sleep_on_the_first_request(
    settings: HubSettings, cache: IntelCache
) -> None:
    calls = RateLimitedClient(5.0, trust_env=False)
    slept: list[float] = []
    calls.sleep = slept.append  # type: ignore[method-assign]
    calls._transport = httpx.MockTransport(lambda request: httpx.Response(200))

    calls.get("https://example.invalid/first")

    assert slept == []
    assert calls.request_count == 1


def test_rate_limiter_records_finish_time_even_on_failure(
    settings: HubSettings, cache: IntelCache
) -> None:
    """A failed request still consumed the feed's time budget; the gap must apply."""

    def _boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("upstream down", request=request)

    calls = RateLimitedClient(1.0, trust_env=False)
    calls._transport = httpx.MockTransport(_boom)
    slept: list[float] = []
    calls.sleep = slept.append  # type: ignore[method-assign]

    with pytest.raises(httpx.ConnectError):
        calls.get("https://example.invalid/one")
    with pytest.raises(httpx.ConnectError):
        calls.get("https://example.invalid/two")

    assert slept, "the limiter forgot the failed request"


def test_zero_gap_means_no_rate_limiting() -> None:
    calls = RateLimitedClient(0.0, trust_env=False)
    slept: list[float] = []
    calls.sleep = slept.append  # type: ignore[method-assign]
    calls._transport = httpx.MockTransport(lambda request: httpx.Response(200))

    calls.get("https://example.invalid/a")
    calls.get("https://example.invalid/b")

    assert slept == []
    assert calls.request_count == 2


def test_default_client_is_rate_limited(
    settings: HubSettings, cache: IntelCache
) -> None:
    """The client the collector builds itself is the rate-limited one."""
    collector = HubCollector(settings, cache)

    assert isinstance(collector.http, RateLimitedClient)
    assert collector.http.min_gap_seconds == settings.upstream_min_gap_seconds


def test_url_log_filter_redacts_httpx_request_lines(
    settings: HubSettings, cache: IntelCache
) -> None:
    """The ``httpx`` INFO request line embeds the keyed URL; the filter must strip it.

    Level-raising alone is not a guarantee: any ``dictConfig`` or a test that sets
    the logger back to INFO would restore the leak. The filter survives that, so this
    test forces the level back to INFO and asserts the URL is still gone.
    """
    keyed = f"https://mb-api.abuse.ch/v2/files/exports/{FAKE_MB_KEY}/recent.csv"
    logger = logging.getLogger("httpx")
    logger.setLevel(logging.INFO)

    records: list[str] = []

    class _Sink(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record.getMessage())

    sink = _Sink(level=logging.DEBUG)
    logger.addHandler(sink)
    try:
        # Build the collector so the filter is installed.
        HubCollector(settings, cache)
        logger.info('HTTP Request: GET %s "HTTP/1.1 401 Unauthorized"', keyed)
    finally:
        logger.removeHandler(sink)

    rendered = "\n".join(records)
    assert records, "the httpx logger did not emit; the assertion would be vacuous"
    assert FAKE_MB_KEY not in rendered, "the keyed URL reached a log record"
    assert "URL omitted" in rendered


def test_rate_limiter_is_shared_by_every_feed(
    settings: HubSettings, cache: IntelCache
) -> None:
    """Every feed client gets the same http object, so one limiter covers all."""
    settings = settings.model_copy(
        update={
            "malwarebazaar_auth_key": SecretStr(FAKE_MB_KEY),
            "otx_api_key": SecretStr(FAKE_OTX_KEY),
        }
    )
    shared = _mock_client(lambda request: httpx.Response(200), base=RateLimitedClient(1.0, trust_env=False))
    collector = _collector(settings, cache, shared)

    for client in (collector.mb, collector.otx, collector.yaraify, collector.urlhaus):
        assert client is not None
        # The clients keep their http client on a private attribute; whatever they
        # call it, it must be the one shared instance.
        injected = [
            value for value in vars(client).values() if isinstance(value, httpx.Client)
        ]
        assert injected == [shared], f"{type(client).__name__} does not use the shared client"


# ---------------------------------------------------------------------------
# sync_once: failures stay contained
# ---------------------------------------------------------------------------


def test_sync_once_returns_minus_one_for_a_failed_feed(
    settings: HubSettings, cache: IntelCache
) -> None:
    def _fail(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "unavailable"})

    collector = _collector(settings, cache, _mock_client(_fail))

    results = collector.sync_once()

    # YARAify is enabled by default and its request fails.
    assert results == {"yaraify_rules": -1}


def test_sync_once_never_raises(settings: HubSettings, cache: IntelCache) -> None:
    """One dead upstream must not stop the pass or propagate out of it."""

    def _explode(request: httpx.Request) -> httpx.Response:
        raise RuntimeError("boom")

    collector = _collector(settings, cache, _mock_client(_explode))

    results = collector.sync_once()  # must not raise

    assert results["yaraify_rules"] == -1


def test_sync_once_runs_every_enabled_feed(
    settings: HubSettings, cache: IntelCache
) -> None:
    settings = settings.model_copy(
        update={
            "malwarebazaar_auth_key": SecretStr(FAKE_MB_KEY),
            "otx_api_key": SecretStr(FAKE_OTX_KEY),
        }
    )
    requested: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        if "mb-api.abuse.ch" in str(request.url):
            return httpx.Response(200, text=MB_EXPORT)
        return httpx.Response(200, json={"results": []})

    collector = _collector(settings, cache, _mock_client(_handler))
    # Keep the test fast and deterministic: the limiter is covered above.
    collector.http = _mock_client(_handler)  # type: ignore[assignment]
    for client in (collector.mb, collector.otx, collector.urlhaus, collector.yaraify):
        if client is not None:
            client._http = collector.http  # type: ignore[attr-defined]

    results = collector.sync_once()

    assert set(results) == {"mb_recent", "mb_full", "otx", "yaraify_rules", "urlhaus_urls"}
    assert all(value >= 0 for value in results.values()), results


def test_sync_once_skips_remaining_feeds_when_stopped(
    settings: HubSettings, cache: IntelCache
) -> None:
    settings = settings.model_copy(
        update={
            "malwarebazaar_auth_key": SecretStr(FAKE_MB_KEY),
            "otx_api_key": SecretStr(FAKE_OTX_KEY),
        }
    )
    collector = _collector(settings, cache, _mock_client(lambda request: httpx.Response(200)))
    collector.stop()

    results = collector.sync_once()

    # A stopped collector reports 0 (not run), never -1 (failed).
    assert results == {
        "mb_recent": 0,
        "mb_full": 0,
        "otx": 0,
        "yaraify_rules": 0,
        "urlhaus_urls": 0,
    }


# ---------------------------------------------------------------------------
# SECURITY: a key must never reach a log record
# ---------------------------------------------------------------------------


@pytest.fixture
def captured_logs(settings: HubSettings) -> Any:
    """Capture every record from the hub and upstream loggers, filtered as in prod.

    ``setup_hub_logging`` clears the *root* handlers, so attaching a capture handler
    to the root is unreliable: the hub's own setup can remove it again and the test
    then asserts against an empty list (a vacuous pass). This fixture instead wraps
    the loggers that actually emit -- the collector, the upstream clients, httpx and
    the root -- and applies the hub's real
    :class:`~pillar_hub.logging.SecretRedactingFilter`, constructed from settings that
    carry the fake credentials, so the capture sees exactly what an operator's
    journal would.

    Every global it touches (root handlers, per-logger handlers, levels,
    ``propagate``) is snapshotted and restored, so this cannot leak logging state
    into unrelated tests in the same session.
    """
    root = logging.getLogger()
    saved_root_handlers = list(root.handlers)
    saved_root_level = root.level
    saved = {
        name: (
            list(logging.getLogger(name).handlers),
            logging.getLogger(name).level,
            logging.getLogger(name).propagate,
        )
        for name in ("", "pillar_hub.collector", "pillar.intel", "httpx")
    }

    # The filter is built from the secrets, so it must be built from settings that
    # actually hold them -- the keyless `settings` fixture would scrub nothing.
    secret_settings = settings.model_copy(
        update={
            "malwarebazaar_auth_key": SecretStr(FAKE_MB_KEY),
            "otx_api_key": SecretStr(FAKE_OTX_KEY),
        }
    )
    redacting = SecretRedactingFilter(secret_settings)
    records: list[str] = []
    loggers = [
        logging.getLogger(),
        logging.getLogger("pillar_hub.collector"),
        logging.getLogger("pillar.intel"),
        logging.getLogger("httpx"),
    ]
    installed: list[tuple[logging.Logger, logging.Handler]] = []

    class _Sink(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            try:
                rendered = record.getMessage()
            except Exception:  # pragma: no cover - never for these records
                rendered = str(record.msg)
            rendered += "\n" + str(record.exc_text or "")
            if record.exc_info is not None:
                import traceback

                rendered += "".join(traceback.format_exception(*record.exc_info))
            records.append(rendered)

    for logger in loggers:
        sink = _Sink(level=logging.DEBUG)
        sink.addFilter(redacting)
        logger.addHandler(sink)
        logger.setLevel(logging.DEBUG)
        logger.propagate = False
        installed.append((logger, sink))

    try:
        yield records
    finally:
        for logger, sink in installed:
            logger.removeHandler(sink)
        for name, (handlers, level, propagate) in saved.items():
            target = logging.getLogger(name)
            target.handlers[:] = handlers
            target.setLevel(level)
            target.propagate = propagate
        root.handlers[:] = saved_root_handlers
        root.setLevel(saved_root_level)


def test_setup_hub_logging_installs_a_redacting_handler(
    settings: HubSettings,
) -> None:
    """The hub's logging setup redacts secrets in whatever it writes to stderr."""
    import io

    secret_settings = settings.model_copy(
        update={"malwarebazaar_auth_key": SecretStr(FAKE_MB_KEY)}
    )
    captured = io.StringIO()
    previous_handlers = list(logging.getLogger().handlers)
    previous_level = logging.getLogger().level

    try:
        setup_hub_logging(secret_settings, level=logging.INFO)
        root = logging.getLogger()
        # Redirect the handler the setup installed, keeping its redacting filter.
        assert root.handlers, "setup_hub_logging installed no handler"
        for handler in root.handlers:
            if isinstance(handler, logging.StreamHandler):
                handler.setStream(captured)
        logging.getLogger("pillar_hub.collector").error(
            "keyed request failed: %s", FAKE_MB_KEY
        )
    finally:
        root = logging.getLogger()
        root.handlers[:] = previous_handlers
        root.setLevel(previous_level)

    written = captured.getvalue()
    assert written, "nothing was written to the handler"
    assert FAKE_MB_KEY not in written, "setup_hub_logging wrote a secret to stderr"
    assert "<redacted>" in written


def test_failing_keyed_request_never_logs_the_key(
    settings: HubSettings, cache: IntelCache, captured_logs: list[str]
) -> None:
    """A 401 on the keyed export path must not put the key in any log record.

    The exact failure mode ``pillar/intel/fetch.py`` documents: the abuse.ch auth key
    is a path segment, ``httpx`` embeds the URL in its exception *and* in its own INFO
    log line, and the collector logs feed failures with ``log.exception``.
    """
    settings = settings.model_copy(
        update={"malwarebazaar_auth_key": SecretStr(FAKE_MB_KEY)}
    )

    def _unauthorized(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "unauthorized"})

    collector = _collector(settings, cache, _mock_client(_unauthorized))

    results = collector.sync_once()
    assert results["mb_recent"] == -1

    rendered = "\n".join(captured_logs)
    # The capture must be live: a silent handler would make every assert below pass
    # for the wrong reason. A feed failure is always logged, so it must be present.
    assert captured_logs, "nothing was captured; the leak assertion would be vacuous"
    assert "feed sync failed" in rendered, rendered

    assert FAKE_MB_KEY not in rendered, "the abuse.ch key leaked into a log record"
    # The scrubbed error renders as 'test…<redacted>', which is the intended shape.
    assert "<redacted>" in rendered


def test_capture_would_see_a_deliberate_leak(
    settings: HubSettings, captured_logs: list[str]
) -> None:
    """Mutation guard: the capture+filter really does observe a leaked key.

    Without this, a broken fixture could make
    ``test_failing_keyed_request_never_logs_the_key`` pass vacuously. Here the key is
    logged on purpose through the same loggers; the redacting filter must catch it,
    which proves both that the capture is wired and that the filter works.
    """
    logging.getLogger("pillar_hub.collector").error("simulated leak: %s", FAKE_MB_KEY)

    assert captured_logs, "the capture fixture is not wired"
    rendered = "\n".join(captured_logs)
    assert FAKE_MB_KEY not in rendered, "the redacting filter did not scrub a logged key"
    assert "<redacted>" in rendered


def test_keyed_failure_leaks_no_key_even_without_the_redacting_filter(
    settings: HubSettings, cache: IntelCache
) -> None:
    """The code path is clean on its own; the filter is only the second layer.

    ``test_failing_keyed_request_never_logs_the_key`` runs with the hub's redacting
    filter installed, so on its own it cannot distinguish "the collector never logs
    the key" from "the filter hid it". This test removes that layer: whatever order
    the two are relied on, neither may be load-bearing alone. It also covers the
    ``httpx`` request logger, which the collector mutes because it would otherwise
    write the keyed URL at INFO.
    """
    secret_settings = settings.model_copy(
        update={"malwarebazaar_auth_key": SecretStr(FAKE_MB_KEY)}
    )
    records: list[str] = []
    installed: list[tuple[logging.Logger, logging.Handler]] = []

    class _Sink(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            rendered = record.getMessage()
            if record.exc_info is not None:
                import traceback

                rendered += "".join(traceback.format_exception(*record.exc_info))
            records.append(rendered)

    for name in ("", "pillar_hub.collector", "pillar.intel", "httpx"):
        logger = logging.getLogger(name)
        sink = _Sink(level=logging.DEBUG)
        logger.addHandler(sink)
        logger.setLevel(logging.DEBUG)
        logger.propagate = False
        installed.append((logger, sink))

    try:

        def _unauthorized(request: httpx.Request) -> httpx.Response:
            return httpx.Response(401, json={"error": "unauthorized"})

        collector = _collector(secret_settings, cache, _mock_client(_unauthorized))
        results = collector.sync_once()
    finally:
        for logger, sink in installed:
            logger.removeHandler(sink)

    assert results["mb_recent"] == -1
    rendered = "\n".join(records)
    assert rendered, "nothing captured; the assertion would be vacuous"
    assert FAKE_MB_KEY not in rendered, (
        "a keyed feed failure logged the credential without the filter's help"
    )


def test_scrubbed_error_has_no_key(
    settings: HubSettings, cache: IntelCache
) -> None:
    """The client's own error path is scrubbed before it reaches the collector."""
    from pillar_hub._vendor.intel.fetch import FeedFetchError

    settings = settings.model_copy(
        update={"malwarebazaar_auth_key": SecretStr(FAKE_MB_KEY)}
    )

    def _unauthorized(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "unauthorized"})

    collector = _collector(settings, cache, _mock_client(_unauthorized))

    with pytest.raises(FeedFetchError) as caught:
        collector.mb.sync_recent()  # type: ignore[union-attr]

    assert FAKE_MB_KEY not in str(caught.value)
    assert FAKE_MB_KEY not in repr(caught.value.__cause__)


def test_request_url_does_carry_the_key_in_the_path(
    settings: HubSettings, cache: IntelCache
) -> None:
    """Guard the premise of the test above: the key really is in the URL path.

    If a future client moved the key to a header this test fails, which is the
    signal to revisit the assumptions in ``pillar/intel/fetch.py``.
    """
    settings = settings.model_copy(
        update={"malwarebazaar_auth_key": SecretStr(FAKE_MB_KEY)}
    )
    seen: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, text=MB_EXPORT)

    collector = _collector(settings, cache, _mock_client(_handler))
    collector.mb.sync_recent()  # type: ignore[union-attr]

    assert seen, "the export request was not made"
    assert FAKE_MB_KEY in seen[0]


# ---------------------------------------------------------------------------
# run_forever / stop
# ---------------------------------------------------------------------------


def test_stop_ends_run_forever_promptly(
    settings: HubSettings, cache: IntelCache
) -> None:
    """stop() must break the loop without waiting out the full interval."""
    settings = settings.model_copy(update={"collect_interval_seconds": 3600})
    collector = _collector(settings, cache, _mock_client(lambda request: httpx.Response(200)))
    passes: list[int] = []

    def _counting_sync_once() -> dict[str, int]:
        passes.append(1)
        return {}

    collector.sync_once = _counting_sync_once  # type: ignore[method-assign]

    import threading

    thread = threading.Thread(target=collector.run_forever, daemon=True)
    thread.start()
    # Give the first pass time to happen, then stop.
    import time as _time

    deadline = _time.monotonic() + 5.0
    while not passes and _time.monotonic() < deadline:
        _time.sleep(0.01)
    collector.stop()
    thread.join(timeout=STOP_POLL_SECONDS * 2 + 5.0)

    assert not thread.is_alive(), "run_forever ignored stop()"
    assert passes, "run_forever never ran a pass"


def test_stop_is_idempotent(settings: HubSettings, cache: IntelCache) -> None:
    collector = _collector(settings, cache, _mock_client(lambda request: httpx.Response(200)))

    collector.stop()
    collector.stop()  # must not raise

    assert collector.sync_once() == {} or all(
        value == 0 for value in collector.sync_once().values()
    )


# ---------------------------------------------------------------------------
# OTX resilience: one bad pulse must not discard the whole pass
# ---------------------------------------------------------------------------


def test_otx_one_failing_pulse_does_not_abort_the_sync(
    cache: IntelCache, tmp_path: Path
) -> None:
    """A single pulse answering 5xx must be skipped, not propagated.

    Regression for the first real feed load: OTX answered one pulse with
    ``502 Bad Gateway`` after 89 seconds, ``raise_for_status()`` propagated it out
    of ``sync_subscribed_pulses``, and every pulse already fetched in that run was
    thrown away -- the cache kept the *previous* run's rows. Partial data with a
    warning is strictly better than no data.
    """
    from pillar_hub._vendor.intel.otx import OtxClient

    pulses = [
        {"id": "good-1"},
        {"id": "bad", "indicators": 1},
        {"id": "good-2"},
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "/pulses/subscribed" in url:
            # First page only; page 2 returns empty so the loop stops.
            if "page=2" in url:
                return httpx.Response(200, json={"results": []})
            return httpx.Response(200, json={"results": pulses})
        if "/pulses/bad/indicators" in url:
            return httpx.Response(502, text="upstream hiccup")
        if "/pulses/good-1/indicators" in url:
            return httpx.Response(
                200,
                json={
                    "results": [
                        {"type": "IPv4", "indicator": "203.0.113.10"},
                    ],
                    "next": None,
                },
            )
        if "/pulses/good-2/indicators" in url:
            return httpx.Response(
                200,
                json={
                    "results": [
                        {"type": "domain", "indicator": "example.invalid"},
                    ],
                    "next": None,
                },
            )
        return httpx.Response(404)

    client = OtxClient(
        "test-token-not-a-real-credential-0000",
        cache,
        httpx.Client(transport=httpx.MockTransport(handler), trust_env=False),
    )

    written = client.sync_subscribed_pulses(min_interval=0)

    # The two healthy pulses must have landed despite the middle one failing.
    assert written >= 2
    values = {row[0] for row in cache._conn.execute("SELECT value FROM indicators")}
    assert "203.0.113.10" in values
    assert "example.invalid" in values


def test_otx_abandons_the_pass_after_consecutive_failures(
    cache: IntelCache, tmp_path: Path
) -> None:
    """A flapping OTX must cost seconds, not the whole unit timeout.

    Second real-load regression. Catching per-pulse errors was not enough: the
    first fix still requested all 100 pulses, and with the collector's 180 s
    timeout every 502 blocked for minutes, so the pass hit the unit's 1800 s
    TimeoutStartSec and collection stopped completely -- a worse outcome than the
    original crash, which at least exited. A bounded number of consecutive
    failures now abandons the pass.
    """
    from pillar_hub._vendor.intel.otx import (
        MAX_CONSECUTIVE_PULSE_FAILURES,
        OtxClient,
    )

    # Many pulses, all failing: the loop must give up long before page 5.
    pulses = [{"id": f"bad-{i}"} for i in range(40)]
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested.append(url)
        if "/pulses/subscribed" in url:
            if "page=1" in url:
                return httpx.Response(200, json={"results": pulses})
            return httpx.Response(200, json={"results": []})
        return httpx.Response(502, text="gateway")

    client = OtxClient(
        "test-token-not-a-real-credential-0000",
        cache,
        httpx.Client(transport=httpx.MockTransport(handler), trust_env=False),
    )

    written = client.sync_subscribed_pulses(min_interval=0)

    assert written == 0
    pulse_calls = [u for u in requested if "/indicators" in u]
    assert len(pulse_calls) == MAX_CONSECUTIVE_PULSE_FAILURES, (
        f"expected the pass to stop after {MAX_CONSECUTIVE_PULSE_FAILURES} "
        f"consecutive failures, made {len(pulse_calls)} pulse requests"
    )


def test_otx_uses_a_short_pulse_timeout() -> None:
    """The per-request timeout must stay far below the collector's default.

    The collector uses 180 s. With ~100 pulses a pass, an 180 s per-pulse timeout
    lets a sick upstream exceed the unit's 1800 s TimeoutStartSec on its own.
    """
    from pillar_hub._vendor.intel.otx import PULSE_TIMEOUT_SECONDS

    assert PULSE_TIMEOUT_SECONDS <= 30.0
    # Worst case for a full pass must fit inside a 1800 s unit timeout with room
    # for the other feeds.
    from pillar_hub._vendor.intel.otx import PULSE_PAGES, PULSES_PER_PAGE

    worst_case = PULSE_PAGES * PULSES_PER_PAGE * PULSE_TIMEOUT_SECONDS
    assert worst_case < 1800, f"worst-case OTX pass is {worst_case}s"


def test_otx_passes_its_own_timeout_even_with_an_injected_client(
    cache: IntelCache,
) -> None:
    """The OTX timeout must be applied per request, not on a self-built client.

    This is the bug that survived the first fix. The collector injects one shared
    client built with HTTP_TIMEOUT_SECONDS = 180, so a timeout set on the client
    OTX would otherwise create itself is never used -- the invariant only holds if
    every call passes ``timeout=`` explicitly.
    """
    from pillar_hub._vendor.intel.otx import PULSE_TIMEOUT_SECONDS, OtxClient

    seen: list[float | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        # httpx exposes the resolved timeout extension on the request.
        timeout = request.extensions.get("timeout")
        seen.append(timeout.get("read") if isinstance(timeout, dict) else None)
        if "/pulses/subscribed" in str(request.url):
            return httpx.Response(200, json={"results": [{"id": "p1"}]})
        return httpx.Response(200, json={"results": [], "next": None})

    # Deliberately a client with a LONG timeout, like the collector's.
    injected = httpx.Client(
        transport=httpx.MockTransport(handler), timeout=180.0, trust_env=False
    )
    client = OtxClient("test-token-not-a-real-credential-0000", cache, injected)
    client.sync_subscribed_pulses(min_interval=0)

    assert seen, "no requests were made"
    assert all(t is not None for t in seen), f"missing per-request timeout: {seen}"
    assert all(t <= PULSE_TIMEOUT_SECONDS for t in seen), (
        f"requests inherited the injected client's timeout instead of OTX's: {seen}"
    )
