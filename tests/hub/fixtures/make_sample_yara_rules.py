"""Regenerate ``sample-yara-rules.tar.zst`` — the fixture shipped to the client repo.

Run this only when the fixture's *contract* changes (a new member, a new index
field, a changed marker). The fixture is deterministic: this script writes exactly
the bytes ``tests/hub/test_rules_fixture.py`` asserts, so regenerating it without a
semantic change must produce an identical file.

    .\\.venv\\Scripts\\python.exe tests/hub/fixtures/make_sample_yara_rules.py

Everything in it is synthetic. The rules match only the strings
``PILLAR-TEST-MARKER-*``; there is no real malware, no real upstream rule text and
no real digest. The `ref` values below are the real commit SHAs of the sources the
hub pins, so the client's index parser is exercised against 40-hex values, but the
*content* is not from those repositories.

Design notes, both deliberate:

* **Two sources, one shared basename.** ``signature-base/php.yar`` and
  ``pressidium/php.yar`` collide by basename across two sources. That is the exact
  case the old flat layout could not represent (H0 §2b D3), and the client must
  prove its per-source namespace keeps them apart.
* **Bare ``rule`` blocks, one per file.** Each file carries exactly one rule so a
  client can assert a 1:1 mapping between files and `rule_count`.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

import zstandard

HERE = Path(__file__).resolve().parent
FIXTURE = HERE / "sample-yara-rules.tar.zst"

#: Member prefix HC-2 requires on every entry.
PREFIX = "yara-rules/"

#: The one marker family the synthetic rules match.
MARKER_PREFIX = "PILLAR-TEST-MARKER"


def _rule(rule_name: str, marker_suffix: str) -> bytes:
    """One synthetic rule that fires on ``PILLAR-TEST-MARKER-<suffix>``."""
    return (
        f"rule {rule_name}\n"
        "{\n"
        "    meta:\n"
        '        description = "synthetic fixture rule; matches a test marker only"\n'
        '        license = "MIT"\n'
        f"    strings:\n"
        f'        $marker = "{MARKER_PREFIX}-{marker_suffix}"\n'
        "    condition:\n"
        "        $marker\n"
        "}\n"
    ).encode()


#: ``path relative to the yara-rules/ prefix -> file content``.
#:
#: ``signature-base/php.yar`` and ``pressidium/php.yar`` share a basename on
#: purpose: it is the collision case (D3).
FILES: dict[str, bytes] = {
    "signature-base/gen_webshells.yar": _rule("Fixture_Webshell", "webshell"),
    "signature-base/php.yar": _rule("Fixture_Signature_Base_Php", "php-a"),
    "pressidium/php.yar": _rule("Fixture_Pressidium_Php", "php-b"),
    "pressidium/Commons/Pressidium-common-eval-usage.yar": _rule(
        "Fixture_Eval_Usage", "eval"
    ),
}

#: The sources the index declares. ``tier`` is per source (HC-3); ``core`` is
#: granted only to a source with zero benign-corpus hits, which is a QA decision —
#: in this fixture it simply demonstrates both values.
SOURCES: list[dict[str, object]] = [
    {
        "id": "pressidium",
        "repo": "pressidium/pressidium-yara-rules",
        "ref": "3e59b43213507c1e49b0969a59a8eb6f62f89636",
        "license": "GPL-3.0",
        "attribution": "Pressidium (synthetic fixture content)",
        "tier": "extended",
    },
    {
        "id": "signature-base",
        "repo": "Neo23x0/signature-base",
        "ref": "fffcaa4d3931d791a2553f01457966144418a316",
        "license": "DRL-1.1",
        "attribution": "Florian Roth / Nextron Systems (synthetic fixture content)",
        "tier": "core",
    },
]

#: Fixed so the archive is reproducible: the fixture is content, not a build log.
GENERATED_AT = "2026-11-29T00:00:00Z"


def _build_index() -> dict[str, object]:
    sources: list[dict[str, object]] = []
    for source in sorted(SOURCES, key=lambda entry: str(entry["id"])):
        source_id = str(source["id"])
        files = [
            {
                "path": path,
                "sha256": hashlib.sha256(content).hexdigest(),
                "rule_count": 1,
            }
            for path, content in sorted(FILES.items())
            if path.startswith(source_id + "/")
        ]
        if not files:
            continue
        sources.append(
            {
                "id": source_id,
                "ref": source["ref"],
                "license": source["license"],
                "attribution": source["attribution"],
                "tier": source["tier"],
                "files": files,
            }
        )
    return {
        "index_schema": 1,
        "generated_at": GENERATED_AT,
        "sources": sources,
    }


def _build_notice() -> bytes:
    lines = [
        "Pillar YARA rule bundle - attribution notice",
        "=============================================",
        "",
        "SYNTHETIC TEST FIXTURE.",
        "",
        "Every rule in this archive matches only the string PILLAR-TEST-MARKER-*",
        "and no real malware. The rules were written for this fixture; they are",
        "NOT copied from the repositories named below. Those repositories are",
        "named because they are the sources the hub pins, and the index carries",
        "their real commit SHAs so a client's 40-hex parser is exercised.",
        "",
        "LICENSING IS NOT RESOLVED BY THIS FILE. See docs/handoff-rules-v1.md in",
        "the hub repository: the real bundle mixes DRL-1.1, LGPL-3.0, GPL-3.0 and",
        "per-rule licences into an Apache-2.0 project and awaits human review.",
        "",
        f"Index generated at: {GENERATED_AT}",
        "",
    ]
    for source in sorted(SOURCES, key=lambda entry: str(entry["id"])):
        lines.extend(
            [
                f"source: {source['id']}",
                f"  repo:        {source['repo']}",
                f"  ref:         {source['ref']}",
                f"  license:     {source['license']}",
                f"  attribution: {source['attribution']}",
                "  note:        synthetic fixture content, not the source's rules",
                "",
            ]
        )
    return "\n".join(lines).encode("utf-8")


def build_archive() -> bytes:
    """Assemble the deterministic zstd tar and return its bytes."""
    members: dict[str, bytes] = {
        f"{PREFIX}INDEX.json": json.dumps(
            _build_index(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8"),
        f"{PREFIX}NOTICE.txt": _build_notice(),
    }
    for path, content in FILES.items():
        members[f"{PREFIX}{path}"] = content

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name in sorted(members):
            data = members[name]
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.type = tarfile.REGTYPE
            archive.addfile(info, io.BytesIO(data))
    return zstandard.ZstdCompressor(level=10).compress(buffer.getvalue())


def main() -> None:
    """Write the fixture and print the values a test or a report needs."""
    payload = build_archive()
    FIXTURE.write_bytes(payload)
    print(f"wrote {FIXTURE}")
    print(f"  bytes  : {len(payload)}")
    print(f"  sha256 : {hashlib.sha256(payload).hexdigest()}")
    index = _build_index()
    print(f"  sources: {[entry['id'] for entry in index['sources']]}")
    print(f"  members: {len(FILES)} rule files + INDEX.json + NOTICE.txt")


if __name__ == "__main__":
    main()
