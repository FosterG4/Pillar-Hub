"""Pillar hub: collect threat intel, build and publish signed snapshot bundles.

This package runs on the hub server only. It is never installed on a cPanel
client; the client side is ``pillar/intel/hub.py`` in the Pillar repo.
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "0.1.0"
