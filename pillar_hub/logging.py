"""Hub logging with automatic secret redaction.

The hub holds the abuse.ch and OTX credentials, and one of them (the abuse.ch
auth key) travels in the URL *path*. A single failed request would otherwise put
the key in the log, so every handler gets a filter that scrubs known secrets and
common ``key=value`` shapes.

This mirrors :mod:`pillar.logging_setup` deliberately: the client and the hub
must not drift apart on "never log a secret" (see ``docs/CONTRACT.md`` §11).
"""

from __future__ import annotations

import logging
import re
import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover - import cycle avoidance only
    from pillar_hub.settings import HubSettings

_SECRET_PATTERNS = [
    re.compile(r"(?i)(auth[-_]?key|api[-_]?key|token|secret)\s*[=:]\s*\S+"),
]


class SecretRedactingFilter(logging.Filter):
    """Scrub every known hub secret, plus ``key=value`` shapes, from a record."""

    def __init__(self, settings: HubSettings) -> None:
        super().__init__()
        self._secrets = [
            value
            for value in (
                settings.malwarebazaar_auth_key.get_secret_value(),
                settings.otx_api_key.get_secret_value(),
            )
            if value
        ]

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        for secret in self._secrets:
            if secret in message:
                message = message.replace(secret, "<redacted>")
        for pattern in _SECRET_PATTERNS:
            message = pattern.sub(r"\1=<redacted>", message)
        record.msg = message
        record.args = ()
        return True


def setup_hub_logging(settings: HubSettings, level: int = logging.INFO) -> None:
    """Install one stderr handler with the redacting filter."""
    handler = logging.StreamHandler(sys.stderr)
    handler.addFilter(SecretRedactingFilter(settings))
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level)


def level_from_name(name: str) -> int:
    """Map ``PILLAR_HUB_LOG_LEVEL`` onto a logging level, defaulting to INFO."""
    return getattr(logging, name.strip().upper(), logging.INFO)
