"""Secret redaction helpers for the hub's vendored intel layer.

Vendored from ``pillar.config`` (Pillar commit 5d6e185) so this package carries
no dependency on the Pillar client at all. Only these two helpers are needed:
the feed clients scrub credentials out of error messages, and the logging setup
scrubs them out of records.

Why the hub owns this code: the hub server must not host a Pillar deployment.
The hub is the data side (it collects from the upstream feeds), the Pillar client
is the consumer side (it only pulls the signed bundle and never holds an abuse.ch
or OTX key). Copying the small, stable pieces here keeps that boundary real.
"""

from __future__ import annotations


def redact(value: str, keep: int = 4) -> str:
    """Redact a secret for safe display/logging.

    Keeps at most ``keep`` leading characters so an operator can tell two keys
    apart in a log without the key itself being recoverable. Byte-identical in
    behaviour to ``pillar.config.redact``; a subtle difference here would mean
    the hub and the client disagree about what "redacted" looks like.
    """
    if not value:
        return "<unset>"
    if len(value) <= keep:
        return "<redacted>"
    return f"{value[:keep]}…<redacted>"


__all__ = ["redact"]
