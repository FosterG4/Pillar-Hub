# Review response — Pillar-Hub & Pillar

*Answer to `Review Diff Pillar-Hub dan Pillar.md`, branch `feat/rule-collector` (hub) and
`feat/tiered-rules` (client) · 29 November 2026*

Every claim below was **tested before it was accepted**. Where the review was right, the code
changed. Where it was wrong, the measurement is shown. Two of the review's findings were more
serious than it could tell from the diff alone; one of its blocking claims does not reproduce.

---

## Blocking issues

### 1. Merge order — the review's premise is wrong, but its advice is still right

**Claim:** an old client flattens paths, so shipping the hub first breaks old clients; ship the
client first.

**Measured.** I ran `main`'s `_extract_yara` — the old flattening extractor — against the real
structured v6 pack (119 rules) on the live client:

```
old extractor reported written=119
rule files: 119
INDEX.json landed: False
NOTICE.txt landed: False
top-level .yar that YaraEngine would compile: 119
```

The old client is **not broken**. It flattens the tree, its non-recursive glob still finds all 119
files, and detection keeps working. What it loses is `INDEX.json`, and therefore the tier, licence
and attribution — every rule then resolves to *unknown provenance*, which the client treats as
`extended` (report only). So the failure mode is **silent loss of metadata**, not a broken scanner.

**Still fixed as the review advised:** client first, rollout, then hub. Scanners that install rules
without their provenance are not the outcome this release exists for. Documented with the
measured evidence in `deploy/hub/README.md` → "Rolling this out to existing clients", including the
one-line check for which clients pulled a structured snapshot.

**Exposure check (review asked):** only the test box ever fetched a structured snapshot.
`grep v000006 /var/log/nginx/pillar-hub.access.log*` → 10 hits, all from `45.32.109.19`. The other
client (`9.154.234.107`) last synced v5 at 13:53 and has not polled since. **No third-party client
has pulled a structured snapshot.** Rollback to v5 remains available and signature-verified.

### 2. Benign corpus is only 42 synthetic files — confirmed, recorded, not silently accepted

Agreed in full, and it is now written into `docs/security-model.md` §6 as a **known limitation**
rather than left implicit. The consequence the review identified is exactly right and is now stated:
no source can honestly be tier `core` on a 42-file hand-written corpus, which is why everything
ships `extended` and nothing auto-quarantines. Building a real corpus (WordPress core releases from
wordpress.org, popular plugins and themes) is the prerequisite for ever raising a tier, and it is
listed as the gate for that.

### 3. YARA Forge licence filter too loose — confirmed and fixed

The review was right, and the numbers are worse than "too loose". Measured on the 20261122 core
pack: **103 of 103 rules carried a source URL** in the `license` field
(`https://github.com/ditekshen/detection/blob/<sha>/LICENSE`), not a licence. Requiring only
non-empty text shipped rules whose licence nobody had established.

There is now an explicit allowlist (`LICENSE_ALLOWLIST`) plus a normaliser, so `GPLv2`,
`GPL v2`, `GPL-2.0` and `GPL-2.0-or-later` agree, while a URL is refused even though it is not
empty. A composite (`MIT OR Apache-2.0`) passes if any alternative is on the list.

Effect on the real bundle: `yara-forge-core` went **103 rules → 2**, because exactly two stated an
actual licence (BSD-2-Clause, DRL-1.1). Stricter than the review asked for, and the correct
direction: a licence that could not be established is not shipped.

### 4. Rule splitter and regex literals — confirmed, and it was firing on real data

**This was the most serious finding and it reproduced immediately.** `_rule_block_end` tracked
strings and comments but not YARA `/.../` regex literals. A regex containing a quote —
`/href="[^"]+"/`, routine in webshell rules — flipped the scanner into a string state that never
closed, so the rule's own `strings` section never balanced and **every following rule vanished with
no error**.

```
[regex with a quote]      split -> 2/3 rules   RULES LOST
[regex with odd quote]    split -> 2/3 rules   RULES LOST
[control: no regex]       split -> 3/3 rules   OK
```

Fixed with a regex-literal context (escape-aware, char-class aware) plus a slash-opens-a-regex
check so `a/b` is not mistaken for one.

Both rem edies the review asked for are in place:

- **Tests with quoted regexes**: 6 parametrised cases, and the fixture is asserted to be valid YARA
  first so a failure can never be blamed on the test.
- **Cross-check against the whole pack**: compile a YARA-valid pack, require the split to return
  every rule. Run against the real Forge core pack —

```
declared rules in pack: 5078
recovered by splitter : 5078
MATCH
```

— the same pack that once degraded to 176 rules.

- **`private`/`global` rules are now dropped**, exactly as advised: split into its own file a
  `private` rule becomes ordinary (and starts reporting matches nobody asked for), and a `global`
  rule stops gating its siblings while it now gates the whole pack. 5 rules in the real pack are
  affected; each is reported with a reason.

---

## Medium items

| Review item | Outcome |
|---|---|
| `fetch.py` docstring claims a sha check the code does not do | **Confirmed.** The docstring now states what is actually verified. A git source is pinned by commit SHA in the URL (immutable transport), which the hub cannot content-verify because `sources.toml` records a commit, not an archive digest. The guarantee is restored downstream: per-file `sha256` in `INDEX.json`, re-verified by QA against the shipped archive. |
| Cache not re-verified | **Fixed.** Each cached archive now gets a `sha256` sidecar, verified on every hit. A tampered entry is detected, re-downloaded **and repaired in place**. Tested by corrupting a byte and asserting a fresh download. |
| Size cap checked after the whole body is in memory | **Fixed.** Downloads stream and the cap is enforced per chunk, including a pre-check on `content-length`. |
| `qa_accept_rule_drop_reason` can stay engaged forever | **Fixed.** The reason lands in the signed `qa` block; if the superseded snapshot already carries the same reason, the drop it authorised has happened and it no longer explains a new one. A new intended drop needs a new reason. **Mutation-tested** — disabling the check makes the test fail. |
| `iocs` part (~397 KB) has no client reader | **Not changed; decision recorded.** The audit already says this. Removing the producer to hide a missing consumer would delete a product feature (`docs/ECOSYSTEM.md` promises IOCs). Kept, narrowed to `url`, gap recorded. Needs a product decision, not a code change. |
| `rule_source` from the first match, tier from the best → `core` label on an `extended` source | **Confirmed and fixed.** Both fields now come from the same winning match. Reproduced: `source=pressidium tier=core`. A mismatched pair is worse than no attribution. Test now asserts the pairing, not just the tier. |

## Small items

| Review item | Outcome |
|---|---|
| `qa.py` `hasattr(bundle, "sha256_file_bytes")` | **Fixed.** Uses `hashlib` directly, so the gate cannot silently compare a different digest. |
| Denylist keyed by file name; prefer `(source, sha256)` | **Noted, not changed.** The builder already matches both basename and `<source_id>/<basename>`. Keying on `(source, sha256)` is the sturdier design and is recorded as follow-up; it changes the data-file shape and deserves its own change. |
| `php-malware-finder` ships nothing, repo archived | **Confirmed** and already in the known gaps. Kept in `sources.toml` with its rejection reason so the decision is visible rather than the source silently vanishing. |
| pressidium licence: README says GPL v2+, LICENSE is GPL v3 | **Confirmed, and left as a contradiction for a human.** `README.md:32` says "GNU GPL v2.0 or later"; `LICENSE:2` is "Version 3, 29 June 2007". Recorded as GPL-3.0 (the LICENSE text is the more specific grant) with the contradiction documented in `sources.toml`. **Neither value is guessed at, and NOTICE.txt still says licensing awaits review.** |
| Client upgrade must restart systemd units | **Confirmed.** It bit during E2E: `pillar-api` ran 15 h of stale code and `/intel` looked empty until restarted. Now recorded. |

---

## Verification after the changes

**Hub** — `451 passed, 1 skipped` (was 438), ruff clean, mypy clean (40 files), and the suite still
passes with no `pillar` package installed.

**Client** — `1073 passed, 17 skipped`, ruff clean, mypy clean (38 files).

**Live re-run on the real servers** with the corrected collector:

```
collect --only rules  ->  28 files (signature-base 12, pressidium 14, yara-forge-core 2)
build v7              ->  yara-rules part 158,115 B, 18 shippable rules after denylist
qa                    ->  PASS: 42 corpus files, 0 malicious verdicts, 18 compiled, 0 skipped
sign / publish        ->  v7 on channel stable
client sync           ->  18 rules in 3 per-source dirs, INDEX.json + NOTICE.txt installed
scan synthetic shell  ->  MALICIOUS from 4 rules, each with its own source, tier and licence
scan benign control   ->  clean
```

The single-use exemption was also exercised on live data: an **81 % drop was refused** because the
superseded snapshot already carried the reason. That is the intended behaviour and the review's
point working.

## What is still open, for a human

1. **Licensing** — DRL-1.1 / LGPL-3.0 / GPL-3.0 / per-rule inside an Apache-2.0 project, plus the
   pressidium README-vs-LICENSE contradiction. Not resolved and not claimed to be.
2. **The benign corpus** — must become real WordPress core/plugin/theme content before any source
   can be tier `core`.
3. **The `iocs` reader** — build one on the client, or drop the part from the default bundle.
4. **Denylist keying** — move from file name to `(source, sha256)`.
