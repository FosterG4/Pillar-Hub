# Collector audit — which upstream feeds earn their place in the bundle

**Phase:** AGENT-1 Step 1 (spec `AGENT-1-PILLAR-HUB.md` Langkah 1). This document exists **before** any
removal code, as the spec requires.
**Repo:** `D:\project\Pillar-hub`, branch `feat/rule-collector`, checked out at `1ac3a0b`.
**Measurement date:** 2026-11-29.
**Corrections applied:** `D:\project\H0-CONTRACT.md` supersedes the spec wherever they disagree; the C-numbers
below refer to its §1. Where H0-CONTRACT itself is wrong, that is recorded in §6.

> ## ⚠ Superseded figure — read this before the numbers
>
> This audit's first version measured the **v2** snapshot quoted in
> `docs/PILLAR-CLIENT-CHANGES.md` and concluded the YARAify pack was **91.7 %** of
> the published bundle. The hub has published three snapshots since. The Lead
> measured the **live v5** manifest directly on `207.148.76.247`:
>
> | Part | Bytes | Share | Items |
> |---|---:|---:|---:|
> | `yara-rules` | 865,977 | **61.4 %** | 2,017 files |
> | `iocs` | 399,227 | **28.3 %** | 37,237 |
> | `ml-supervised` | 73,130 | 5.2 % | 2,742 |
> | `hashes.sha256` | 42,378 | 3.0 % | 1,324 |
> | `hashes.md5` | 18,474 | 1.3 % | 1,154 |
> | `waf-rules` | 5,271 | 0.4 % | 21 |
> | `hashes.sha1` | 3,170 | 0.2 % | 158 |
> | `waf-rules-c` | 1,926 | 0.1 % | 21 |
> | **total** | **1,409,553** | | |
>
> **The conclusion survives; two of its numbers do not:**
>
> 1. YARAify is **61.4 %**, not 91.7 %. It is still the largest part and still the
>    part to remove from the default build.
> 2. **Live snapshots are not empty.** v5 carries 1,324 sha256 hashes, 1,154 md5,
>    158 sha1 and 37,237 IOCs — **31.3 % of the bundle**, with a real consumer
>    (the hash matcher). Every "**0 B**" in the table below describes **v2**, which
>    was built from an empty cache before any abuse.ch/OTX key was configured. It
>    is kept here as history, not as current fact.
>
> v5's own signed `qa` block also records `rule_count: 2010, skipped_count: 8,
> benign_corpus_files: 42, benign_malicious_verdicts: 3` — a published snapshot
> whose rules condemn three benign files. That is defect **D5** in
> `H0-CONTRACT.md` §2b, and fixing it is part of this phase; see §6.9 below,
> which found the same mechanism from the other direction.

The question this answers: **for each feed the hub actually runs, who consumes its artifact, what does it cost
in the published snapshot, and should it stay in the default build?**

---

## 1. Ground truth: the job list, from the code

`pillar_hub/collector.py::_jobs()` (`pillar_hub/collector.py:252-291`) is the only feed list that exists. It is
built from the client objects created in `HubCollector.__init__` (`pillar_hub/collector.py:199-227`), each
gated on a setting and/or a credential:

| Job name | Registered at | Gate |
|---|---|---|
| `mb_recent` | `pillar_hub/collector.py:263-265` | abuse.ch auth key (`:200-201`), interval `mb_recent_interval_minutes` (`settings.py:58`) |
| `mb_full` | `pillar_hub/collector.py:266` | same client, interval `mb_full_interval_hours` (`settings.py:59`) |
| `otx` | `pillar_hub/collector.py:270-272` | OTX API key (`:206-207`), interval `otx_interval_minutes` (`settings.py:60`) |
| `yaraify_rules` | `pillar_hub/collector.py:276-278` | `settings.yaraify_enabled` (`settings.py:50`) — **default `True`** |
| `urlhaus_urls` | `pillar_hub/collector.py:282-284` | `settings.urlhaus_enabled` **and** abuse.ch auth key (`:218`), interval `urlhaus_interval_minutes` (`settings.py:62`) |
| `mb_batch_hourly` / `mb_batch_daily` | `pillar_hub/collector.py:285-290` | `settings.mb_batches_enabled` (`settings.py:52`) — **default `False`**; kind from `mb_batches_kind` (`settings.py:53`) |

`urlhaus_clamav` is **not** a job. See §3.

## 2. The audit table

"Size in snapshot" is the bytes this feed contributes to the published bundle. Two sources are used, and they
are labelled because they differ in strength:

- **live v2** — the real manifest of the snapshot published at `v000002` on the live hub, recorded in
  `docs/PILLAR-CLIENT-CHANGES.md:39-45` and verified by the Lead against the running hub.
- **measured** — measured in this working tree with the repo's own `pillar_hub.builder` code on synthetic
  payloads of realistic shape (method and raw numbers in §5).

| Feed | What it produces | Size in snapshot | Consumer — grep evidence (`file:line`) | Decision |
|---|---|---|---|---|
| `mb_recent` | `indicators` rows: `sha256` + `md5` only (see §6.4) | **0 B** live v2 — `hashes.sha256.bin.zst` is **9 B, i.e. empty**; formula is 32 B per sha256 (`measured`, incompressible) | `pillar_hub/builder.py:764` `pack_hash_block(self._cache.hash_values(itype), itype)` → part `hashes.sha256` (`builder.py:769`); consumed by the client scanner: `pillar_hub/_vendor/scanner/pipeline.py:181-184` → `HashLookup` (`_vendor/scanner/hashes.py:39-44`) → match at `pipeline.py:223-227` | **Keep** |
| `mb_full` | same shape as `mb_recent` | **0 B** live v2 (same part); 32 B per sha256 (`measured`) | same as above | **Keep** |
| `otx` | `indicators` rows of type `sha256`/`sha1`/`md5` **and** `ipv4`/`domain`/`hostname`/`url` (`_vendor/intel/otx.py:50-60`, written at `:142-173`) | **0 B** live v2 — `iocs.jsonl.zst` is **9 B, i.e. empty**; hashes would land in the 32 B/hash block; non-hash lines cost ≈17.4 B/line compressed (`measured`) | Hashes: `builder.py:764` → `pipeline.py:181-184` (**real consumer**). Non-hash: `builder.py:773-774` writes them to `iocs.jsonl.zst`, and **no code reads that part** — no reader in this repo (grep `iocs` → only `builder.py` + `docs/` + tests) and none in the pinned client (`.pillar-pinned/`: zero matches for `iocs.jsonl`). The client's only matcher is the hash set (`_vendor/scanner/hashes.py:39-44`); nothing compares an IP/domain/hostname/URL to anything | **Narrow** (hashes kept, non-hash dropped) — needs Lead sign-off, see §4.2 |
| `urlhaus_urls` | `indicators` rows of type `url` (`_vendor/intel/urlhaus.py:113-126`) **plus** a downloaded artifact `<state_dir>/feeds/urlhaus-recent.csv` (`urlhaus.py:84-86`) and a `feed_files` row (`:90-96`) | **0 B** live v2 (`iocs` empty); ≈19.0 B/line compressed for URL-shaped indicators (`measured`) | **No consumer.** The `url` itype reaches only `iocs.jsonl.zst` (`builder.py:773-774`), which nothing reads (see the OTX row). The CSV artifact is written at `urlhaus.py:85-86` and read by nothing (grep `urlhaus-recent` → only the writer, its client test, and `.pillar-pinned/`). The `feed_files` row *is* read — by the **client** status page, `.pillar-pinned/pillar/api/app.py:708` (`for name in ("yaraify_rules", "urlhaus_urls")`) | **Keep** — see §4.3 for why "no consumer" does not mean "delete" here |
| `yaraify_rules` | **Not indicators.** Extracts a ZIP of `.yar` files into `resolved_yara_rules_dir` (`_vendor/intel/yaraify.py:77-115`, flattening at `:104-113`) and records `feed_files` (`:67-73`) | **866 KB · 2,017 rules = 61.4 % of the live v5 snapshot** (865,977 B of 1,409,553 B; it was 91.7 % of the older v2 — see the box at the top); ≈440 B per rule file compressed (`measured`, `866·1024/2017`) | `pillar_hub/builder.py:786-790` (`build_yara_tar` → part `yara-rules`) → compiled by the QA gate at `pillar_hub/qa.py:664-708` → compiled on the client by `YaraEngine` (`_vendor/scanner/yara_engine.py:150-179`) → matched at `pipeline.py:229-235` | **Delete from the default build** — see §4.1 |
| `mb_batch_hourly` / `mb_batch_daily` | `sha256` indicators derived from archive member names, samples discarded (`_vendor/intel/mb_batches.py:107-137`) | **0 B** live v2 (off by default); 32 B per sha256 (`measured`) | same hash path as `mb_recent` (`builder.py:764`) | **Keep, default off** — already correct, no change (§4.4) |
| `urlhaus_clamav` | **Does not exist.** No such job, no such client, no such setting | — | — | **Delete — already done before this phase** (§3) |

## 3. `urlhaus_clamav`: the decision is already history

The spec's Step 1 asks us to decide whether to "delete" the URLhaus ClamAV DB feed. That decision is already
implemented, and this audit records it rather than re-litigating it:

- No `urlhaus_clamav` job exists in `pillar_hub/collector.py::_jobs()` (`:252-291`) — the list has exactly the
  six jobs in §1.
- No client, no setting and no build path references it. Grep across the repo (excluding `.venv`/caches) finds
  three incidental mentions and no code: `pillar_hub/settings.py:92` (a docstring about "ClamAV DBs"),
  `pillar_hub/_vendor/intel/cache.py:31` (a schema comment listing example feed names) and
  `pillar_hub/_vendor/intel/cache.py:163` (a docstring).
- `resolved_feeds_dir` (`settings.py:91-93`) exists only because `UrlhausClient` needs an output directory
  (`collector.py:220`), not because a ClamAV database is stored there.

**Correction to H0-CONTRACT C9:** that note says `urlhaus_clamav` "survives only in
`pillar/intel/hub.py::LEGACY_FEED_NAMES`". No such symbol and no such file exist in this checkout — grep for
`LEGACY_FEED_NAMES` returns **zero** matches anywhere, and `.pillar-pinned/` is pinned at Pillar `5d6e185`
(`.pillar-pinned/.pinned-commit`), whose `pillar/intel/` predates the hub client entirely (no `hub.py`). The
substance of C9 stands; its citation is stale. Nothing to delete, nothing to change.

## 4. Decisions, with the reasoning that produced them

The spec's decision rule is: relevant to web/server files → **Keep**; mixed → **Narrow**; dominated by
Windows PE / Android / Mac **and no consumer in Pillar** → **Delete from the default build**.

### 4.1 `yaraify_rules` → **Delete from the default build**

This is the finding the audit exists for.

1. **It is 61.4 % of the published payload.** 865,977 B of a 1,409,553 B snapshot on live **v5** (not the
   91.7 % / 967,129 B this audit first measured on v2 — see the box at the top). It is the single largest part
   of every bundle the hub publishes, and the second largest (`iocs`, 28.3 %) at least has a consumer for its
   hash rows; the YARA pack is Windows-PE rules for a PHP hosting server.
2. **It is Windows-PE-oriented, and the code says so itself.** `_vendor/scanner/yara_engine.py:153-156`: *"The
   built-in PHP/webshell rules are always included: the YARAify pack is Windows-PE malware, which would
   otherwise replace the rules that matter most on a hosting server."* The Lead confirmed the 2,020 files on
   the live hub are named `AgentTesla_*`, `AELECH*`, `aachum_Stealcv2` — families that do not run on a cPanel
   web root.
3. **It is a proven false-positive source.** `pillar_hub/data/yara-rule-denylist.json` carries three rules
   condemned by the benign-corpus gate, each with the evidence recorded: `DetectEncryptedVariants.yar` and
   `RANSOMWARE.yar` (both match the literal word "encrypted" with `any of them`) and
   `MULTI_Malware_RemcosRAT_ForgeAuto_4785f0c3.yar` (matches ordinary HTML tags). A YARA match is *strong
   evidence on its own* (`qa.py` docstring), so those rules would quarantine benign customer files on every
   client at once. That is measured, not hypothetical: it happened on live data (`AGENTS.md`, "The QA gate is
   the last line before signing").
4. **The arithmetic is exact.** 2,020 files on disk − 3 denylisted = 2,017 shipped, which is precisely the
   `2,017 rules` in the live v2 notes (`docs/PILLAR-CLIENT-CHANGES.md:42`). The denylist is working; the pack
   is still the wrong pack.

**What "delete" means here.** Flip the default of `settings.yaraify_enabled` (`settings.py:50`) from `True` to
`False`. The collector code, the client and the denylist all stay — an operator who wants the upstream pack can
set `PILLAR_HUB_YARAIFY_ENABLED=1`, and the benign-corpus gate plus the denylist still apply to it. This is a
*default-build* decision, implemented by the knob that already exists, not by deleting code.

### 4.2 `otx` → **Narrow** (proposed; needs the Lead to confirm, because the IOC path is outside my file scope)

OTX is genuinely mixed. Its hashes are consumed by the scanner exactly like MalwareBazaar's; its
`ipv4`/`domain`/`hostname`/`url` rows are not consumed by anything, because the client has no matcher for them:

- `Scanner._refresh_lookup()` loads only `sha256`, `sha1`, `md5` (`_vendor/scanner/pipeline.py:181-184`).
- `HashLookup` builds exactly those three sets (`_vendor/scanner/hashes.py:39-44`) and `check()` compares file
  digests (`:66-72`).
- The `/waf/upload-check` route that calls `lookup_hash` is fed **SHA-256 digests of uploaded temp files**
  (`.pillar-pinned/pillar/api/app.py:561`; the PHP sensor builds them at
  `.pillar-pinned/waf/php-sensor/pillar-sensor.php:800-812`). It cannot ever be handed an IP or a domain.

So "narrow to hash and URL" is the right direction, but even `url` has no consumer today. The defensible
reading of the spec's intent, and what this audit proposes:

- **Keep** the hash itypes — they feed the one matcher that exists.
- **Keep** `url` — it is the one non-hash class that is at least *about* the web, it is cheap (≈19 B/line
  compressed), and `docs/ECOSYSTEM.md:26` promises IOCs as a hub product.
- **Drop** `ipv4`/`domain`/`hostname` — no matcher, no reader, pure payload.

Config-driven, not hardcoded (spec Langkah 6): a setting listing the allowed non-hash IOC types, defaulting to
`["url"]`. **This touches the `iocs` path in `pillar_hub/builder.py`, which H0-CONTRACT §4 gives me only "YARA
part" of, so the Lead must approve the scope before task-3 implements it.** If the Lead prefers, the whole IOC
question can be deferred — see the open item in §7.

### 4.3 `urlhaus_urls` → **Keep**, with the zero-consumer fact recorded

URLhaus is the one feed whose artifact class matches the target: URLs used for redirect/JS-injection chains on
compromised hosting. The spec's own expectation is "likely Keep", and the artifact is cheap.

But the audit must not hide the awkward half: **its output currently has no consumer.** The `url` indicators go
into `iocs.jsonl.zst` (`builder.py:773-774`) and nothing reads that part; the downloadable CSV
(`_vendor/intel/urlhaus.py:85-86`) is read by nothing. So today it is 100 % payload for 0 % detection value.

Deleting it would be the wrong fix. The iocs part *is* part of the frozen bundle (`docs/CONTRACT.md:111-116`,
`pillar_common/bundle.py:48`) and the client installs it; the missing reader is a known client-side gap, not
evidence that URL data is worthless. Removing the producer to hide a missing consumer would silently delete a
product feature. **Keep the feed, and record the consumer gap as an open item (§7.1).**

### 4.4 `mb_batch_hourly` / `mb_batch_daily` → **Keep, default off** (no change)

Already correct and no code change is needed. `mb_batches_enabled` defaults to `False` (`settings.py:52`),
which is the right default for a second reason beyond its own docstring: the batches are redundant with
`mb_recent` for detection purposes — both write `sha256` rows with `source="malwarebazaar"`
(`_vendor/intel/mb_batches.py:134-136` vs `_vendor/intel/malwarebazaar.py:114-118`), so the batch client adds
freshness, not new kinds of evidence, while downloading tens of megabytes per hour under a fair-use policy that
asks not to. It stays available for an operator who wants it.

### 4.5 What is *not* narrowed, and why: MalwareBazaar `full.csv`

The spec asks us to "count the proportion of `file_type`" in `full.csv` and narrow to relevant types if the
majority is exe/dll/apk. **That instruction is not executable against the data the collector actually parses**,
and the honest answer is to say so rather than invent a number:

- The real export is **headerless**: `_vendor/intel/malwarebazaar.py:74-91` documents and detects both shapes,
  and the headerless branch (`:107-118`) reads **only** field 1 (SHA-256) and field 2 (MD5) out of 14 quoted
  fields. There is no `file_type` column in the parsed record at all.
- Verified mechanically: parsing a real-shaped headerless row through the repo's own parser yields itypes
  `['md5', 'sha256']` and nothing else (§5).
- There is no local copy of a real export to count against, and the live hub's cache is on the server the Lead
  owns. `docker`/network are not options for a unit-test-safe measurement.

So `mb_recent`/`mb_full` stay **Keep**, unnarrowed. Narrowing by file type would require a different dataset
(per-type API queries), which multiplies upstream requests against a fair-use budget — a design change, not an
audit finding.

### 4.6 Two small side effects of the same measurement

- **`hashes.sha1.bin.zst` is dead in production.** The headerless export carries no SHA-1 field
  (`_vendor/intel/malwarebazaar.py:107-118`), so the sha1 part is only ever populated from a header-bearing
  export, which is not what abuse.ch serves. `builder.py:763-770` already ships sha1/md5 only when values
  exist, so this costs nothing — but it means the "optional parts" in `docs/CONTRACT.md:118-123` will in
  practice only ever be md5. Noted, no action.
- **`md5` does have a real consumer** (`pipeline.py:181-184` loads it), so it must not be dropped as "legacy".

## 5. The numbers, and which ones I could not measure

### 5.1 Live v2 snapshot composition — **historical**, superseded by v5 (see the box at the top)

Source: `docs/PILLAR-CLIENT-CHANGES.md:39-45` (the Lead's verified read of the live hub's v2 manifest).

| Part | Bytes | Share |
|---|---:|---:|
| `yara-rules.tar.zst` | 886,784 | **91.7 %** |
| `ml-supervised.json` | 73,130 | 7.6 % |
| `waf-rules.json` | 5,271 | 0.5 % |
| `waf-rules.txt` | 1,926 | 0.2 % |
| `hashes.sha256.bin.zst` | **9** | 0.0 % |
| `iocs.jsonl.zst` | **9** | 0.0 % |
| **Total** | **967,129** | |

Two facts fall out, and they are the audit's headline:

1. **On v2 the YARA pack was 91.7 % of everything the hub published**, and it is the pack that exists to catch
   Windows-PE malware on a PHP hosting server. On **v5** it is **61.4 %** — still the largest part of the
   bundle, still the one to remove from the default build.
2. **On v2 the blocklist the scanner consults was empty.** 9 bytes is the zstd frame for zero bytes (§5.2),
   so that bundle shipped **0 hashes and 0 IOCs**. **This no longer holds:** v5 carries 1,324 sha256 hashes,
   1,154 md5, 158 sha1 and 37,237 IOCs — 31.3 % of the bundle — and the hash rows have a real consumer. The
   "0 hashes" reading was the consequence of no abuse.ch/OTX key being configured at the time
   (`docs/PILLAR-CLIENT-CHANGES.md:47-50`), not a permanent property.

   The sequencing conclusion survives, with a better reason. Do not flip `yaraify_enabled` to its new `False`
   default **alone**: on v5 the bundle has real detection content today, and the curated PHP/WordPress
   collector (Steps 2-4) is what replaces the YARAify pack's share. Landing the flip by itself would swap a
   large-but-mis-aimed pack for nothing, in the same release. Land the collector first or with it.

### 5.2 Measured in this tree (`pillar_hub.builder` code, synthetic payloads)

Method: import `pack_hash_block`/`compress_part`/`ZSTD_LEVEL` from `pillar_hub.builder` and run them over
synthetic payloads of realistic shape. Throwaway scripts were kept in `$env:TEMP`, never in the tree.

| Measurement | Result |
|---|---|
| `zstd` frame for an empty payload (explains the 9 B parts) | **9 B** |
| SHA-256 block, zstd level 10 | **32.00 B per hash, ratio 1.0000** — i.e. incompressible; 1,000,000 hashes → 32,000,745 B |
| IOC line (URLhaus-shaped `url` rows) | **≈19.0 B per line** compressed (50,000 rows: 4,663,910 B raw → 948,778 B) |
| IOC line (OTX-shaped mixed `ipv4`/`domain`/`hostname`/`url`) | **≈17.4 B per line** compressed (50,000 rows: 3,611,324 B raw → 868,663 B) |
| YARA pack, per file | **≈440 B per rule file** compressed (866·1024 B / 2,017) |
| Denylist arithmetic | 2,020 on disk − 3 denylisted = **2,017** shipped, matching live v2 exactly |
| Benign corpus size | **42 files** (§6.6) |
| Real MalwareBazaar headerless row, through the repo's own parser | itypes = `['md5', 'sha256']` — **no `sha1`, no `file_type`** |

So the size formulas for a hub with real keys are: `hashes.sha256` ≈ **32 B × hashes**,
`hashes.md5` ≈ **16 B × hashes**, `iocs` ≈ **17-19 B × non-hash indicators** — all of them negligible beside
the YARA pack until the hash list reaches the tens of millions.

### 5.3 What I could not measure, and why

| Not measured | Why | Consequence |
|---|---|---|
| Real volume of `mb_recent`/`mb_full`/`otx`/`urlhaus_urls` | No abuse.ch or OTX key is configured anywhere in this checkout (`.env` absent, no `PILLAR_*` in the environment), and the live hub's `hub.db` is on the server the Lead owns. Four throwaway `hub.db` files under `$env:TEMP` from earlier sessions were inspected as a long shot: all have `indicators: 0 rows`. | Sizes for these feeds | Per-item sizes use the formulas in §5.2. The live volumes are now known from **v5**: 1,324 sha256 / 1,154 md5 / 158 sha1 hashes and 37,237 IOCs, i.e. 31.3 % of the bundle. Nothing here can be "the overwhelming majority" by construction: the hash block is incompressible at 32 B/row. |
| `file_type` proportion in `full.csv` | The column does not exist in the export the collector parses — the headerless branch reads 2 of 14 fields (`_vendor/intel/malwarebazaar.py:107-118`). Verified by parsing a real-shaped row. | The "narrow by file type" branch of the spec is **not executable**; recorded as a spec-reality conflict (§6.4) rather than guessed. |
| OTX "ratio of indicators that ever matched" | **Not measurable on this hub — decision deferred to the human.** Three independent reasons: (a) the schema has no hit counter — `indicators` is `(value, itype, source, source_ref, first_seen, last_seen)` (`_vendor/intel/cache.py:15-23`), with no `hits`/`matched_at` column; (b) nothing writes match feedback — grep for `upsert_many`/`record_hit`/`mark_seen` across `_vendor/scanner/` returns **zero** matches, so a scan result never reaches the cache; (c) the only cache with real data is on the Lead's server. | The OTX narrowing in §4.2 is justified by **consumer evidence** (which matcher exists) rather than by a match ratio. The ratio claim is explicitly **not** made. |

## 6. Spec vs reality — conflicts found while auditing

| # | Claim | Reality (evidence) | Consequence |
|---|---|---|---|
| 6.1 | **C9**: the feeds to audit are "MalwareBazaar `full.csv`, batches, URLhaus ClamAV DB, AlienVault OTX" | The real job list is the six in §1. `urlhaus_clamav` does not exist. | Audit done against the real list; ClamAV recorded as already-removed (§3). |
| 6.2 | **C9**: `urlhaus_clamav` "survives only in `pillar/intel/hub.py::LEGACY_FEED_NAMES`" | No `LEGACY_FEED_NAMES` and no `pillar/intel/hub.py` in this checkout; `.pillar-pinned/` is at `5d6e185`, which predates the hub client. Grep: zero matches. | C9's substance holds; its citation is stale. Recommend correcting C9's last sentence. |
| 6.3 | **C3**: baseline gate is 303 passed, 1 skipped | Confirmed today: `303 passed, 1 skipped`, ruff clean, mypy clean over 32 files (§8). | The no-regression floor is 303/1 as stated. |
| 6.4 | Spec Step 1: count the proportion of `file_type` in `full.csv` | `full.csv` is served **headerless**, 14 quoted fields, and the parser reads only SHA-256 + MD5 (`_vendor/intel/malwarebazaar.py:107-118`). No `file_type` field exists in the parsed record. | The instruction is **not executable**; MalwareBazaar stays unnarrowed (§4.5). |
| 6.5 | Spec Step 1: "check the ratio of OTX indicators that ever matched" | No hit-counter column (`_vendor/intel/cache.py:15-23`) and no match-feedback write path (grep: zero). | **Not measurable — deferred to the human.** Justification for OTX narrowing is consumer-based instead (§4.2, §5.3). |
| 6.6 | **C4**: the benign corpus holds "48 files, in-repo" | **42 files**, measured: `pillar_hub/data/benign-corpus`, 42 regular files, 34,628 B total (18 `.php`, 5 `.html`, 4 `.htaccess`, 4 `.js`, 4 `.sh`, 2 `.cron`, 2 `.ini`, 1 `.css`, 1 `.json`, 1 `.svg`). `AGENTS.md`, `docs/CONTRACT.md:76` and the live gate output ("3 of 42") all say 42. | C4's count is wrong; the path and the setting name are right. The count must be read at runtime (`qa.py:496`), never hardcoded. |
| 6.7 | Spec Langkah 6: "delete the collector code in the Hub if no other consumer" (for the ClamAV feed) | There is no collector code to delete (§3). | Nothing to remove; the step is satisfied by §3 being recorded. |
| 6.8 | **`docs/hub.md:19`**: "YARAify and **URLhaus need no key** of their own" | `UrlhausClient.__init__` raises without a key: `_vendor/intel/urlhaus.py:60-61` (`"URLhaus auth key is required (PILLAR_MALWAREBAZAAR_AUTH_KEY)"`), and the collector gates the client on it: `pillar_hub/collector.py:218` (`if self.settings.urlhaus_enabled and auth_key`). URLhaus uses the **same abuse.ch key** as MalwareBazaar. | The sentence is technically about *a distinct* key and URLhaus does reuse the abuse.ch one — but as written it reads as "configure nothing", and an operator who sets `PILLAR_HUB_URLHAUS_ENABLED=1` with no abuse.ch key silently gets **no URLhaus job at all** (the client is never constructed, so `_jobs()` never appends it). `docs/hub.md` is in my scope (H0-CONTRACT §4); recommended fix in task-3: say "URLhaus reuses the abuse.ch auth key; without it the feed is skipped". |

### 6.9 A latent defect this audit surfaced (outside Step 1, must be handled in task-3)

`Builder._qa_block()` measures the benign corpus against the **raw, unfiltered** rules directory, not against
the rules that actually ship:

- `pillar_hub/builder.py:786` takes `yara_dir = settings.resolved_yara_rules_dir`;
- `:821` passes that same `yara_dir` into `_qa_block`, and `:851-857` scans it with `measure_benign_corpus`;
- `measure_benign_corpus` builds `YaraEngine(yara_rules_dir)` (`qa.py:223`), which compiles **every** `.yar` in
  the directory — including the ones the denylist removed from the tar at `builder.py:788`.

Meanwhile the *gate* is correct: `qa.py:732-739` extracts the **shipped tar** and scans that. So the manifest's
`qa.benign_malicious_verdicts` can disagree with QA's own count — and nothing compares them. QA enforces
agreement for `rule_count` (`qa.py:698-705`) but **not** for the two benign-corpus counters, even though the
builder's own docstring (`builder.py:749-757`) promises that QA "re-measures independently and refuses the
snapshot if the manifest claim and its own measurement disagree".

**Relevance to task-3:** the new structured collector makes this worse before it gets better, because the raw
directory and the shipped member set will diverge in *layout* as well as in denylisting. The step that fixes
the layout must compile and measure **the same member set** everywhere — builder measurement, manifest claim,
QA verification — or the manifest will start publishing a benign-corpus number that describes rules the hub
never ships. Recorded here so it is not discovered in review.

## 7. Open items for the human / the Lead

1. **The IOC part has no reader anywhere.** `iocs.jsonl.zst` is produced (`builder.py:773-774`), shipped
   (`docs/CONTRACT.md:112`), installed by the client, and consumed by nothing — in this repo or in the pinned
   client (`.pillar-pinned/`: zero matches for `iocs.jsonl`). Either the client grows a consumer, or the part
   is documented as payload-for-the-future. This decision is what determines whether §4.2's `url` IOC has any
   value at all; it is not a hub-side call alone.
2. **Narrowing OTX's non-hash types needs the Lead's scope approval** — it edits the `iocs` path of
   `pillar_hub/builder.py`, which H0-CONTRACT §4 gives me only the "YARA part" of (§4.2).
3. **Sequencing the YARAify default flip.** On live **v5** the YARA pack is 61.4 % of the bundle and the hash
   and IOC parts are 31.3 % — so the bundle is not YARA-only, but the YARA pack is still the largest single
   contributor and it is mis-aimed. Flipping `yaraify_enabled` to `False` without the curated PHP/WordPress
   collector in place would shrink the payload by 62 % and replace it with nothing, in one release. The flip
   must land together with, or after, Steps 2-4; the QA delta gate (D6) is the mechanism that forces the drop
   to be explained when it happens.
4. **Legal review is still open** and is not mine to close: `docs/security-model.md:108-121` (abuse.ch
   redistribution, OTX/YARAify terms, no-AI-training clause) and the per-source licences in spec Langkah 8
   remain "menunggu tinjauan manusia".

## 8. Gate at the time of writing

No code was changed to produce this document — it is the only file added. The repo gate is unchanged and
green:

```
.\.venv\Scripts\python.exe -m pytest -o addopts= tests/hub
================== 303 passed, 1 skipped in 93.18s (0:01:33) ==================

.\.venv\Scripts\python.exe -m ruff check .
All checks passed!

.\.venv\Scripts\python.exe -m mypy pillar_common pillar_hub
Success: no issues found in 32 source files
```
