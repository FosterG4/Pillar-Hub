"""Collect YARA rule files from pinned public sources.

The entry point is :func:`pillar_hub.collect.rules.collector.collect_rules`,
which fetches every source declared in ``sources.toml``, filters it, compiles
each file on its own, and writes the structured tree described by HC-2:

```
<rules_dir>/INDEX.json
<rules_dir>/NOTICE.txt
<rules_dir>/<source_id>/<original relative path>.yar
```

Two invariants shape every module here:

**Nothing from a source is executed.** The only operations performed on
downloaded bytes are ``tarfile``/``zipfile`` member reads and ``yara.compile``.
No ``exec``, no ``import``, no git hooks, no shell.

**The output is a byte-for-byte function of its inputs.** Files are sorted,
tar members carry ``mtime=0``/``uid=gid=0``, and ``INDEX.json`` reuses the
previous ``generated_at`` when the content fingerprint is unchanged, so
collecting twice from identical upstream bytes produces identical files.
"""

from __future__ import annotations

__all__: list[str] = []
