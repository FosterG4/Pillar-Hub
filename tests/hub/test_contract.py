"""Contract tests between this hub and the Pillar client.

The two repos share exactly one piece of code: ``pillar_common/bundle.py``. It
defines the signed wire format, so the hub and the client must agree on it byte
for byte. If they drift, a hub can publish a bundle its own clients reject -- or
worse, accept one it should not. Nothing else in this repository is shared with
Pillar (the hub vendors what it needs and owns its own data), which is exactly
why this one file deserves its own test.

The comparison runs in two ways:

* **Against a local Pillar checkout**, when one is present, so a developer who
  edits the client's copy finds out immediately.
* **Against nothing**, when no checkout exists, in which case the test skips with
  the reason recorded rather than passing vacuously. The real CI check belongs on
  the client side, where the file is pinned to a hub release.

Environment:
    ``PILLAR_CHECKOUT``  optional path to a Pillar working copy.
"""

from __future__ import annotations

import filecmp
import os
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
HUB_BUNDLE = REPO_ROOT / "pillar_common" / "bundle.py"

#: The client's copy of the shared contract, relative to a Pillar checkout.
CLIENT_BUNDLE_REL = Path("pillar_common") / "bundle.py"


def _client_bundle() -> Path | None:
    """Locate the client's copy of ``bundle.py``, or ``None``.

    Candidates, in order: an explicit ``PILLAR_CHECKOUT``, then the conventional
    sibling checkout used on the development machine. Never a hardcoded absolute
    path beyond that -- a developer's directory layout is not a fact the repo can
    assume.
    """
    candidates: list[Path] = []
    env = os.environ.get("PILLAR_CHECKOUT", "").strip()
    if env:
        candidates.append(Path(env))
    candidates.append(REPO_ROOT.parent / "Pillar")
    for root in candidates:
        candidate = root / CLIENT_BUNDLE_REL
        if candidate.is_file():
            return candidate
    return None


def test_bundle_module_exists_here() -> None:
    """The hub always has its copy; this can never be skipped."""
    assert HUB_BUNDLE.is_file(), f"missing shared contract module: {HUB_BUNDLE}"


def test_hub_bundle_declares_schema_version() -> None:
    """Sanity-check that we are looking at the real module, not an empty stub."""
    from pillar_common import bundle

    assert bundle.SCHEMA_VERSION == 1
    # The closed sets are the contract; a silent change to them is a wire change.
    assert "hashes.sha256" in bundle.REQUIRED_PARTS
    assert "ml-supervised" in bundle.REQUIRED_PARTS
    assert bundle.SIGNATURE_LENGTH == 64


def test_bundle_is_byte_identical_to_the_client_copy() -> None:
    """The shared file must be unchanged between the two repositories.

    Byte-identical, not merely behaviourally equal: the file IS the contract, and
    a whitespace-level "cleanup" on one side is exactly how two copies start to
    diverge before someone changes a default.
    """
    client_bundle = _client_bundle()
    if client_bundle is None:
        pytest.skip(
            "no Pillar checkout found (set PILLAR_CHECKOUT); the cross-repo "
            "comparison cannot run here. The authoritative check lives on the "
            "client side, pinned to a hub release."
        )

    assert filecmp.cmp(HUB_BUNDLE, client_bundle, shallow=False), (
        "pillar_common/bundle.py differs between the hub and the client.\n"
        f"  hub:    {HUB_BUNDLE}\n"
        f"  client: {client_bundle}\n"
        "This file is the signed wire format. Change it in one repository and "
        "copy it to the other in the SAME change -- a hub publishing a format its "
        "clients do not implement is a fleet-wide outage."
    )
