"""Contract tests for the fixture shipped to the client agent (H0 §5.2).

``tests/hub/fixtures/sample-yara-rules.tar.zst`` is the artifact AGENT-2's test
suite consumes, so it is versioned content with a contract, not a scratch file.
These tests pin every property the client relies on:

* the HC-2 member layout (``yara-rules/`` prefix, two metadata files, per-source
  subfolders) and the determinism metadata on each member;
* an ``INDEX.json`` that is exactly HC-3's shape, with hashes that match the
  files beside it;
* namespaces the client composes as ``<source_id>/<basename>`` (HC-5), which is
  what carries ``rule_source``;
* a rule that actually fires on the synthetic marker, so a client integration
  test has something real to detect.

Regenerating the fixture must not change its bytes; a diff here means the
contract moved and AGENT-2 has to be told.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest
import zstandard

from pillar_hub.collect.rules.compile_check import MemberEngine
from pillar_hub.qa import _validate_member_name
from tests.hub.fixtures.make_sample_yara_rules import build_archive as build_fixture

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "sample-yara-rules.tar.zst"

#: The prefix HC-2 puts on every member.
PREFIX = "yara-rules/"

#: Marker strings the fixture rules match. Synthetic by construction.
MARKERS = (
    "PILLAR-TEST-MARKER-webshell",
    "PILLAR-TEST-MARKER-php-a",
    "PILLAR-TEST-MARKER-php-b",
    "PILLAR-TEST-MARKER-eval",
)

#: The basename the fixture deliberately duplicates across two sources. This is
#: the case the old flat layout could not represent (H0 §2b D3), so the client
#: must prove its per-source namespace keeps both.
COLLIDING_BASENAME = "php.yar"


@pytest.fixture(scope="module")
def members() -> list[tuple[str, bytes]]:
    raw = FIXTURE.read_bytes()
    payload = zstandard.ZstdDecompressor().decompress(raw)
    extracted: list[tuple[str, bytes]] = []
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        for member in archive.getmembers():
            assert member.isfile()
            handle = archive.extractfile(member)
            assert handle is not None
            extracted.append((member.name, handle.read()))
    return extracted


def test_the_fixture_exists():
    assert FIXTURE.is_file(), (
        "the fixture AGENT-2 consumes is missing; regenerate it from the synthetic sources"
    )


def test_every_member_passes_the_gate_s_archive_validation(members):
    """QA's own hostile-archive checks must accept the fixture."""
    for name, _data in members:
        assert _validate_member_name(name) == name


def test_the_member_layout_is_hc2(members):
    names = [name for name, _data in members]
    assert all(name.startswith(PREFIX) for name in names), names
    assert f"{PREFIX}INDEX.json" in names
    assert f"{PREFIX}NOTICE.txt" in names
    rules = [name for name in names if name.lower().endswith((".yar", ".yara"))]
    assert rules, "the fixture carries no rule file"
    for name in rules:
        relative = name[len(PREFIX) :]
        assert "/" in relative, f"{name} has no <source_id>/<path> shape"


def test_no_extra_member_kinds(members):
    """Only rules and the two metadata files: nothing else may ship."""
    allowed_metadata = {f"{PREFIX}INDEX.json", f"{PREFIX}NOTICE.txt"}
    for name, _data in members:
        if name in allowed_metadata:
            continue
        assert name.lower().endswith((".yar", ".yara")), f"{name} is neither a rule nor metadata"


def test_members_carry_no_timestamps_or_ownership(members):
    raw = FIXTURE.read_bytes()
    payload = zstandard.ZstdDecompressor().decompress(raw)
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        for member in archive.getmembers():
            assert member.mtime == 0
            assert (member.uid, member.gid) == (0, 0)
            assert (member.uname, member.gname) == ("", "")
            assert member.mode == 0o644
            assert member.type == tarfile.REGTYPE


def test_member_order_is_sorted(members):
    names = [name for name, _data in members]
    assert names == sorted(names)


def test_the_index_is_hc3_shaped(members):
    document = json.loads(dict(members)[f"{PREFIX}INDEX.json"].decode("utf-8"))
    assert document["index_schema"] == 1
    assert document["generated_at"].endswith("Z")
    assert set(document) == {"index_schema", "generated_at", "sources"}

    sources = document["sources"]
    assert [entry["id"] for entry in sources] == sorted(entry["id"] for entry in sources)
    for entry in sources:
        assert set(entry) == {"id", "ref", "license", "attribution", "tier", "files"}
        assert entry["tier"] in {"core", "extended"}
        assert len(entry["ref"]) == 40
        paths = [item["path"] for item in entry["files"]]
        assert paths == sorted(paths)
        for item in entry["files"]:
            assert set(item) == {"path", "sha256", "rule_count"}
            assert item["path"].startswith(entry["id"] + "/")
            assert item["rule_count"] >= 1


def test_every_index_hash_matches_the_shipped_file(members):
    """The client verifies these, so a mismatch would fail its load."""
    contents = dict(members)
    document = json.loads(contents[f"{PREFIX}INDEX.json"].decode("utf-8"))
    checked = 0
    for entry in document["sources"]:
        for item in entry["files"]:
            member = f"{PREFIX}{item['path']}"
            assert member in contents, f"index names a file that is not shipped: {member}"
            actual = hashlib.sha256(contents[member]).hexdigest()
            assert actual == item["sha256"], f"{member}: index hash does not match"
            checked += 1
    assert checked, "the index lists no file"


def test_the_notice_names_every_source(members):
    text = dict(members)[f"{PREFIX}NOTICE.txt"].decode("utf-8")
    document = json.loads(dict(members)[f"{PREFIX}INDEX.json"].decode("utf-8"))
    for entry in document["sources"]:
        assert f"source: {entry['id']}" in text
        assert entry["attribution"] in text
        assert entry["license"] in text


def test_the_pack_compiles_and_namespaces_per_source(members):
    """HC-5: the namespace is ``<source_id>/<basename>``, which carries rule_source."""
    engine = MemberEngine(members=tuple(members), strip_prefix=PREFIX)
    assert engine.available is True
    assert engine.skipped_count == 0
    assert engine.rule_count == 4

    namespaces = set(engine._namespaced_sources())
    document = json.loads(dict(members)[f"{PREFIX}INDEX.json"].decode("utf-8"))
    known_ids = {entry["id"] for entry in document["sources"]}
    for namespace in namespaces:
        source_id = namespace.split("/", 1)[0]
        assert source_id in known_ids, f"namespace {namespace!r} is not under a known source"


def test_a_basename_collides_across_sources_and_stays_distinct(members):
    """The D3 case: two sources ship ``php.yar``, and both must survive.

    Under the old flat layout one silently overwrote the other. Here they must be
    two distinct members with two distinct namespaces, and the two rules must be
    independently detectable — which is what proves the client's per-source
    namespace actually separates them.
    """
    names = [name for name, _data in members]
    colliding = [name for name in names if name.endswith("/" + COLLIDING_BASENAME)]
    assert len(colliding) == 2, f"expected a basename collision, got {colliding}"
    assert colliding == [
        f"{PREFIX}pressidium/{COLLIDING_BASENAME}",
        f"{PREFIX}signature-base/{COLLIDING_BASENAME}",
    ]

    engine = MemberEngine(members=tuple(members), strip_prefix=PREFIX)
    namespaces = set(engine._namespaced_sources())
    assert f"pressidium/{COLLIDING_BASENAME}" in namespaces
    assert f"signature-base/{COLLIDING_BASENAME}" in namespaces

    # Each colliding rule fires on its own marker, and only on its own marker.
    a = engine.scan_data(b"PILLAR-TEST-MARKER-php-a")
    b = engine.scan_data(b"PILLAR-TEST-MARKER-php-b")
    assert [match.namespace for match in a] == [f"signature-base/{COLLIDING_BASENAME}"]
    assert [match.namespace for match in b] == [f"pressidium/{COLLIDING_BASENAME}"]


def test_both_tiers_are_represented(members):
    """``core`` and ``extended`` are per source (HC-3); the client maps both."""
    document = json.loads(dict(members)[f"{PREFIX}INDEX.json"].decode("utf-8"))
    assert {entry["tier"] for entry in document["sources"]} == {"core", "extended"}


def test_each_rule_fires_on_its_own_synthetic_marker(members):
    """A client integration test needs a rule that actually detects something."""
    engine = MemberEngine(members=tuple(members), strip_prefix=PREFIX)
    for marker in MARKERS:
        matches = engine.scan_data(marker.encode("utf-8"))
        assert matches, f"no rule matched {marker!r}"
        assert all(match.namespace for match in matches)


def test_the_archive_is_deterministic(members):
    """Rebuilding from the same members must produce identical bytes."""
    rebuilt = build_fixture()
    assert rebuilt == FIXTURE.read_bytes(), (
        "the committed fixture is not the deterministic output of its members; "
        "regenerate it with tests/hub/fixtures/make_sample_yara_rules.py"
    )
    # And the generator itself is deterministic, run twice in one process.
    assert build_fixture() == build_fixture()
