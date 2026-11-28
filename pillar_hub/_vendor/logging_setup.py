"""A tiny ``get_logger`` shim for the vendored intel layer.

Pillar's ``get_logger`` is a thin wrapper over :func:`logging.getLogger`; the
hub does not reuse Pillar's logging *setup* (it has its own redacting handler in
``pillar_hub.logging``), so only the accessor is reproduced here. Keeping it
separate means the vendored modules can log the same way they always did without
dragging in a settings object they do not need.
"""

from __future__ import annotations

import logging


def get_logger(name: str) -> logging.Logger:
    """Return the logger for ``name`` (the module ``__name__``)."""
    return logging.getLogger(name)


__all__ = ["get_logger"]
