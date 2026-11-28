"""HTTP helpers shared by the threat-intel clients.

Both abuse.ch export APIs put the auth key in the URL *path*
(``/v2/files/exports/<AUTH_KEY>/...``), and ``httpx`` embeds the request URL in
its exception messages. Left alone, a single 401 writes the operator's key into
the agent log, because :mod:`pillar.intel.scheduler` records feed failures with
``log.exception``. Any request whose URL carries a secret must therefore go
through :func:`get_scrubbed`, which re-raises a key-free error.

``raise ... from None`` is deliberate: it drops the original exception from the
rendered traceback, so the key cannot leak through a chained context either.
"""

from __future__ import annotations

import httpx

from pillar_hub._vendor.config import redact


class FeedFetchError(RuntimeError):
    """A feed request failed. The message never contains the auth key."""


def get_scrubbed(http: httpx.Client, url: str, secret: str) -> httpx.Response:
    """GET ``url``, raising :class:`FeedFetchError` with ``secret`` redacted.

    Args:
        http: Client to use.
        url: Request URL, which may embed ``secret`` in its path.
        secret: Credential to scrub from the error message; empty is allowed.

    Returns:
        The response, with ``raise_for_status()`` already applied.

    Raises:
        FeedFetchError: For any transport or HTTP-status error.
    """
    try:
        response = http.get(url)
        response.raise_for_status()
    except Exception as exc:  # noqa: BLE001 - any failure must be scrubbed
        message = f"{type(exc).__name__}: {exc}"
        if secret:
            message = message.replace(secret, redact(secret))
        raise FeedFetchError(message) from None
    return response
