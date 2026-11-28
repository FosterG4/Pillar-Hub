# Changelog

All notable changes to the Pillar hub. The bundle/manifest format is frozen in
[`docs/CONTRACT.md`](docs/CONTRACT.md); changes to the *inner* archive layout are
governed by the handoff contract and recorded here with their reasons.

## Unreleased — tiered YARA rule collection

### Added

- **`pillar-hub-rules.service` + `pillar-hub-rules.timer`**: a separate, opt-in
  systemd pair for `collect --only rules`, mirroring the existing feed-collector pair.
  It is **not** part of `collect`'s default pass. Daily (`OnUnitActiveSec=1d`), not
  every five minutes, because every rule source is pinned to a commit SHA and the
  collector is deterministic — a frequent tick would re-download ~8 MB to produce
  identical bytes. `install.sh` seeds the tree and enables it;
  `PILLAR_HUB_INSTALL_RULES_TIMER=0` skips that.
- **Structured YARA rule collector** (`pillar_hub/collect/rules/`): fetches pinned
  public rule repositories at a full 40-hex commit SHA, filters them, compiles every
  file on its own, and writes the HC-2 tree (`INDEX.json`, `NOTICE.txt`,
  `<source_id>/<relative path>.yar`) that the builder ships. Four sources are
  declared in `sources.toml`: `signature-base`, `php-malware-finder`, `pressidium`
  and `yara-forge-core`. A branch or tag is rejected as a pin.
- **`qa_accept_rule_drop_reason`**: a stated reason that lets the `yara-rules` part
  fall below the item-drop floor, recorded inside the manifest's signed `qa` block.
  It exempts no other part, and only applies when the drop actually happens.
- **`rules_dir`** (`<STATE_DIR>/rules`) and **`ioc_types`** (`url`) settings.
- **`tests/hub/fixtures/sample-yara-rules.tar.zst`**: a deterministic HC-2 fixture
  for the client repository, with a contract test pinning its layout, index hashes,
  namespaces and byte-for-byte reproducibility.

### Changed

- **`yaraify_enabled` now defaults to `false`.** The upstream pack was **61.4 %** of
  the live snapshot (865,977 B of 1,409,553 B on v5), it is Windows-PE oriented, and
  three of its rules are already denylisted with the evidence that condemned them.
  `PILLAR_HUB_YARAIFY_ENABLED=true` restores it. Measured on the real sources, the
  curated pack is **129 rule files / 1.94 MB** instead of 2,017 files.
  Rationale and numbers: [`docs/collector-audit.md`](docs/collector-audit.md) §4.1.
- **The `iocs` part is narrowed to `url` by default.** The client's only matcher
  consumes hashes, so `ipv4`/`domain`/`hostname` were payload with no consumer.
  `PILLAR_HUB_IOC_TYPES` restores the old behaviour; the part's format is unchanged
  (HC-4).
- **The manifest's `qa` block is measured against the shipped member set**, not the
  raw rules directory. It also gains `accepted_rule_drop_reason` when one is set; the
  closed manifest schema is untouched (it is a free-form dict).

### Fixed

- **The collect-time and build/QA-time compilers disagreed about the same pack.** The
  collector compiled each file with `filepaths=` (which resolves YARA `include`
  relative to the file) while the build/QA engine compiled with `sources=` (no base
  directory, so *every* `include` failed). Wrapper files such as
  `pressidium/Pressidium-commons-init.yar` therefore compiled at collection time and
  were counted as **skipped** at build time, and `skipped` was never even recorded
  when all files failed. Both paths now compile with `filepaths=` using the client's
  own namespace (`<source_id>/<basename>`, HC-5), so "129 files compile" means what a
  client will actually load. Pinned by `TestBothCompilePathsAgree`.
- **Ten `pressidium` rules condemned 35 of 42 benign corpus files and are now
  denylisted with measured evidence.** `common_unix_commands` alone is 20 two-to-four
  character strings (`chmod`, `cat`, `ps`, `rm`, …) with condition `1 of them`: it fired
  306 times across 34 corpus files, including `assets-bootstrap-5.3.3.min.js` and
  `analytics-gtag-and-pixels.js`. Shipping it would have condemned essentially every
  JS and CSS file a customer owns. The entries record the rule name, condition shape,
  hit count and named corpus files. Four are the rule *definitions*; six are files that
  `include` them, because YARA `include` copies the included rules into the including
  file's compilation unit. Result: 42 corpus files scanned, **0 hits**, 119 rules
  compiled.
- **A published snapshot could record benign-corpus hits and ship anyway.** Live v5's
  signed `qa` block reads `benign_malicious_verdicts: 3` because the builder measured
  the denylisted-inclusive source directory while QA measured the shipped archive, and
  only `rule_count` was ever compared. QA now compares **all four** self-reported
  values (`benign_corpus_files`, `benign_malicious_verdicts`, `rule_count`,
  `skipped_count`) against its own measurement and refuses a snapshot whose `qa` block
  claims a nonzero hit count.
- **QA measured a flattened shadow of the shipped pack.** A structured (HC-2) archive
  extracted to a flat directory and handed to a directory-globbing engine finds zero
  top-level `.yar` files, so a full pack measured as empty — the "unmeasured snapshot
  must not be signed" failure. QA now compiles the member set explicitly and
  namespaced, and hard-fails when a pack with rules compiles nothing.
- **The denylist matched only basenames**, which the new `<source_id>/<basename>`
  layout would have silently disabled. It now matches both forms, so the live entries
  keep working.
- **The YARA Forge splitter miscounted braces.** Braces inside strings and comments
  were counted, so one rule containing a literal `{` consumed the rest of the pack:
  5,078 rules became 176 and only 3 survived the filter instead of 105. The split now
  scans string and comment contexts properly.

### Changed (corrections after the live end-to-end)

- **Duplicate rule names across different namespaces no longer fail the gate.** They
  are **reported** (in `CollectReport.duplicate_rule_names`, the collect output and the
  QA log), because the spec says detect-and-report and a cross-namespace duplicate is
  not a compile conflict: verified directly that `yara.compile(filepaths=...)` keeps
  both rules, each match carrying its own namespace. The pack really has one such case
  (`malicious_PHP_code_snippet1` in two files) and it is harmless. **Hard failure is
  kept for the case that genuinely breaks a client**: two members resolving to the
  *same* client namespace, or a rule declared twice inside one file.

### Known gaps (updated)

- The rules tree is only refreshed when `collect --only rules` is run; no timer is
  installed for it yet, and it is not part of the default `collect` pass.
- Licensing is **not** resolved: the bundle mixes DRL-1.1, LGPL-3.0, GPL-3.0 and
  per-rule YARA Forge licences into an Apache-2.0 project. Redistribution outside the
  owner's own infrastructure needs a human decision —
  [`docs/handoff-rules-v1.md`](docs/handoff-rules-v1.md) §7.
- `php-malware-finder` ships **nothing** under this layout: its only kept file needs a
  whitelist `include` that HC-2 excludes, so it is rejected with that reason.
