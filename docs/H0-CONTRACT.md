# H0 — Shared handoff contract v1 (binding for both agents)

Written by the **lead** after verifying the real state of both repositories on 2026-11-29.
`AGENT-1-PILLAR-HUB.md` and `AGENT-2-PILLAR.md` remain the specification. This file is the
**verified correction layer**: where a line below contradicts a spec file, this file wins, because
every line here was checked against the code and against the upstream sources.

Both agents read this file before writing code. Anything not settled here and not settled in the
spec files is **not to be guessed**: stop, write it in your handoff doc, and report it.

---

## 1. Where the agent specs are wrong (verified)

| # | Spec claim | Reality | Decision |
|---|---|---|---|
| C1 | AGENT-2 §5: "Ubah default `yaraify_rules` menjadi nonaktif di mode standalone" / "Mode standalone tetap default dan tetap berfungsi" | **Standalone feed mode was removed in Pillar Phase 10.** `pillar/intel/` holds only `cache.py`, `hub.py`, `scheduler.py`, `__init__.py`. `Settings` has **no** `yaraify_*`, `urlhaus_*`, `malwarebazaar_*` or `otx_*` fields. No field named `yaraify_rules` exists anywhere. | **AGENT-2 Step 5 is void.** There is nothing to disable. Do not reintroduce feed settings, a mode switch or a legacy flag (`Pillar/AGENTS.md` bans it explicitly). Record this in `docs/rules-audit.md` as the deviation, and note that the YARAify feed cleanup now lives **only** on the hub side (AGENT-1 Step 6). |
| C2 | AGENT-2 §0: "Jalankan baseline … 460 tes (362 unit + 98 integrasi Docker)" | Fresh run today: **924 passed, 17 skipped** (`--ignore=tests/integration`). Those are **941 unit tests collected**; the full suite collects 1049 (941 unit + 108 integration). *Corrected 2026-11-29: an earlier draft of this line said "941 passed, 17 skipped", which double-counted — 941 is the collected count, not the passed count.* | Use `924 passed, 17 skipped` as the no-regression floor for the unit suite, and 1049 collected for the full suite. |
| C3 | AGENT-1 Gate: "299 passed, 1 skipped" | Fresh run today: **303 passed, 1 skipped**. | Use **303 passed, 1 skipped** as the no-regression floor. |
| C4 | AGENT-1 Step 5: env `PILLAR_HUB_BENIGN_CORPUS` | **No such env var exists or is read.** The corpus is resolved through `HubSettings.resolved_qa_benign_corpus_dir` → `PILLAR_HUB_QA_BENIGN_CORPUS_DIR` → default `pillar_hub/data/benign-corpus`, which holds **42 files / 34,628 B** (corrected 2026-11-29 — an earlier draft said 48; the live gate output, `docs/CONTRACT.md:76` and `AGENTS.md` all say 42). | QA must honour the spec's intent (corpus outside the repo) via the **existing** setting `PILLAR_HUB_QA_BENIGN_CORPUS_DIR`. Accept the spec's env name as an **alias** if cheap, but the setting is the contract. Do not invent a second configuration path. Dev-time runs use the in-repo corpus. |
| C5 | AGENT-1 Step 3: `pressidium/pressidium-yara-rules` license `GPL-2.0-or-later` | GitHub reports **`GPL-3.0`**. | Record **`GPL-3.0`** in `sources.toml` / `NOTICE.txt`. License is a human decision (Step 8) — do not "fix" the claim by guessing. |
| C6 | AGENT-1 Step 3: `jvoisin/php-malware-finder` → `include = ["data/*.yar"]` | The repo is **archived**. `data/*.yar` matches `php.yar` **and `whitelist.yar`**. `data/php.yar` `include`s the whitelist files (`data/whitelists/*.yar`) — they are YARA `include` dependencies, not standalone rules. | **Exclude `data/whitelist*.yar` and `data/whitelists/**`.** A rule file that uses `include` cannot compile standalone; if `data/php.yar` turns out to need them, the whole source is dropped and reported (spec Step 3 note), not hacked around. Verify by compiling. Archived-but-pinned is acceptable; flag it for the human. |
| C7 | AGENT-1 Step 2/3: `signature-base` `include = ["yara/*webshell*.yar", "yara/*php*.yar", "yara/*wordpress*.yar", "yara/*cms*.yar"]` | Verified against the tree: matches **13** files (`gen_webshells.yar` 300 KB, `thor-webshells.yar` 393 KB, `cn_pentestset_webshells.yar`, `apt_laudanum_webshells.yar`, `gen_cn_webshells.yar`, …) and **no** wordpress/cms files exist — so the WordPress coverage must come from `pressidium` + `php-malware-finder`. `signature-base` license SPDX is `NOASSERTION` on GitHub but the repo carries **DRL-1.1**. | Keep the globs. Record `DRL-1.1` as the declared license **and** note "SPDX NOASSERTION on GitHub — human must confirm". |
| C8 | AGENT-1 Step 3: `yara-forge` `filter = "php\|webshell\|wordpress\|wp-\|cms"` "saring per rule bila bisa; verifikasi" | The `core`/`extended`/`full` assets are **zips of rule files**, and rules are combined. Per-rule filtering requires parsing each rule block out of the pack. Release `20261122` assets confirmed: `yara-forge-rules-core.zip` (1.72 MB), `-extended.zip`, `-full.zip`. | **Split rules out of the pack file-by-file**: a rule whose `meta` lacks a clear `license` is **excluded** (spec: "Jika metadata lisensi hilang atau tidak jelas, kecualikan"). Ship the surviving rules as `.yar` files named after their origin rule, under `yara-forge-core/`. Licensing is per-rule. If splitting proves unsafe, ship nothing from this source and report — an empty source is acceptable, a wrong-license source is not. |
| C9 | AGENT-1 Step 1: "MalwareBazaar `full.csv`, batches, URLhaus ClamAV DB, AlienVault OTX" | These feeds run **here** (hub collector), not in Pillar: `pillar_hub/collector.py` wires `mb_recent`, `mb_full`, `otx`, `yaraify_rules`, `urlhaus_urls`, `mb_batch_hourly/daily`. **`urlhaus_clamav`** no longer exists as a hub job — it survives only as a string in **`Pillar`'s** `pillar/intel/hub.py:78` `LEGACY_FEED_NAMES` (verified: zero matches anywhere under `Pillar-hub`, six under `Pillar`). *Corrected 2026-11-29: AGENT-1 reported "no such symbol exists" because it grepped the hub repo; the symbol is in the client repo, where this contract always placed it.* | Audit against the **real** job list. `urlhaus_clamav`'s "delete if no consumer" decision is already made — record it as such. |
| C10 | Both: "tanda tangan tetap offline", "jangan sentuh `sign`" | Confirmed: `pillar_hub/publisher.py` verifies, `sign` lives in `cli.py`. The private key never touches a build. | Unchanged. Neither agent may add a flag that signs during build/publish. |

---

## 2. The handoff contract (HC-1 … HC-5), final and binding

Identical in both spec files; restated here because it is the only interface. **Do not deviate.**

**HC-1 — no manifest schema change.** `docs/CONTRACT.md` §1.3 is frozen and closed. Every new fact
lives **inside** `yara-rules.tar.zst`. The `yara-rules` part key, its `file`, `sha256`, `size` and
`items` fields are untouched.

**HC-2 — tarball layout** (note: one extra top-level directory, matching the spec):

```
yara-rules/
  INDEX.json
  NOTICE.txt
  <source_id>/<original relative path>.yar
```

- The archive is **no longer flat**. The member names carry `yara-rules/` then `<source_id>/`.
- Only `.yar` / `.yara` files plus the two metadata files. No directories as explicit members
  (implicit parent dirs are fine, but prefer file-only members), no symlinks, no `..`, no absolute
  paths, `mtime=0`, `uid=gid=0`, empty owner names, sorted member order.
- **Normalise the path**: strip a leading `./`, collapse duplicate slashes, and reject any component
  that is empty, `.` or `..`.

**HC-3 — `INDEX.json`**, exactly this shape (`index_schema` is `1`):

```json
{
  "index_schema": 1,
  "generated_at": "2026-11-29T00:00:00Z",
  "sources": [
    {
      "id": "signature-base",
      "ref": "<40 hex commit sha>",
      "license": "DRL-1.1",
      "attribution": "Florian Roth / Nextron Systems",
      "tier": "core",
      "files": [
        {"path": "signature-base/yara/gen_webshells.yar", "sha256": "<hex>", "rule_count": 12}
      ]
    }
  ]
}
```

- `sources` is sorted by `id`; `files` sorted by `path`.
- `tier` is `core` or `extended` and is **per source** in this schema. Only a source with **zero
  benign-corpus hits on every file** may be `core`.
- `path` is the member path relative to the **`yara-rules/` prefix**, i.e.
  `"<source_id>/<original relative path>"` — the same string the client composes its namespace from.
- `sha256` is the hex digest of the **file content as shipped** (unmodified from the source).
- `generated_at` is ISO-8601 UTC, `...Z`.
- `NOTICE.txt` is plain text listing, per source: `id`, `repo`, `ref`, `license`, `attribution`.

**HC-4 —** `hashes.sha256.bin.zst`, the sha1/md5 parts and `iocs.jsonl.zst` keep their exact current
format. Hash filtering happens **only** on the hub. The client's `_read_hash_bins` attributions must
not change.

**HC-5 —** The client compiles each file with namespace `"<source_id>/<basename>"` and **skips a file
that fails to compile**. Verified: `yara.compile(filepaths=...)` accepts `/` in a namespace key on
yara-python 4.5.4 (both `sources=` and `filepaths=`), and the resulting `YaraMatch.namespace` is the
exact key. So the namespace is the transport for `rule_source`.

---

### Live hub snapshot composition — measured by the lead on 207.148.76.247, 2026-11-29

The audit in `docs/collector-audit.md` used the **v2** manifest quoted in `docs/PILLAR-CLIENT-CHANGES.md`.
The hub has published three snapshots since. **These are the live v5 numbers and they supersede v2 for
any decision:**

| Part | Bytes | Share | Items |
|---|---:|---:|---:|
| `yara-rules` | 865,977 | **61.4 %** | 2,017 files |
| `iocs` | 399,227 | **28.3 %** | 37,237 |
| `ml-supervised` | 73,130 | 5.2 % | 2,742 |
| `hashes.sha256` | 42,378 | 3.0 % | 1,324 |
| `hashes.md5` | 18,474 | 1.3 % | 1,154 |
| `waf-rules` | 5,271 | 0.4 % | 21 |
| `hashes.sha1` | 3,170 | 0.2 % | 158 |
| `waf-rules-c` | 1,926 | 0.1 % | 21 |
| **total** | **1,409,553** | | |

Its `qa` block records `rule_count: 2010, skipped_count: 8, benign_corpus_files: 42,
benign_malicious_verdicts: 3`. **Read that last number again: the currently published snapshot has 3
benign-corpus hits.** The gate that is supposed to refuse exactly that did not, because it compared
`rule_count` only. That is gap §2b D5 below and it must be fixed in this phase.

Two consequences that change the plan:

- **The audit's premise is right, its headline number is stale.** YARAify is **61.4 %** of the payload on
  v5, not 91.7 %. It is still the largest part and still the one to remove, but quote the v5 figure.
- **Live snapshots are NOT empty.** v5 carries 1,324 sha256 hashes and 37,237 IOCs. The audit's "0 B" rows
  describe v2, which was built from an empty cache. Do not conclude from v2 that hashes and IOCs are
  worthless — they are 31.3 % of the live bundle and they *do* have a consumer.

## 2b. Blocking defects found while auditing (verified by the lead)

**D1 — the client's extractor filters the metadata files out.**

`pillar/intel/hub.py:708`:

```python
rules = [m for m in members if m.isfile() and m.name.endswith((".yar", ".yara"))]
```

`INDEX.json` and `NOTICE.txt` do **not** end in `.yar`, so they are dropped before extraction even
starts. The tier/licence/attribution data HC-3 puts in `INDEX.json` would therefore never reach the
client, and every consumer would fall back to "no index". **AGENT-2 must ship `INDEX.json` and
`NOTICE.txt` alongside the rules**, and must still refuse anything that is neither a rule file nor one
of those two names.

**D2 — flattening is, accidentally, the current path-traversal defence.**

`_extract_yara()` has **no** `..` / absolute-path check; it is safe today only because
`os.path.basename()` strips the path entirely. AGENT-2 verified this empirically: a member named
`../../etc/passwd.yar` lands as `passwd.yar` *inside* the destination. So **removing the flatten
without adding explicit validation converts a naming bug into a directory-traversal hole.** The fix
must do both in the same change:

- reject any member whose normalised path is absolute, contains a `..` component, or escapes the
  extract root (compare resolved paths, not strings);
- reject symlinks / non-regular members (already the case — keep it);
- keep the member-count and uncompressed-size caps;
- then preserve the `yara-rules/`-relative path.

**D3 — the current namespace makes duplicate basenames collide silently.**

`/var/lib/pillar/yara-rules/` today holds **2,017** flat files and the engine namespaces by `p.stem`.
Two sources both shipping `php.yar` would land on the key `php`, and the second would overwrite the
first with no log line. `php.yar` is a real filename in `php-malware-finder`, so this is not
hypothetical. The per-source namespace (`<source_id>/<basename>`) fixes it — and AGENT-2 confirmed
`yara-python` 4.5.4 round-trips a `/` namespace unchanged.

**D7 — the denylist matches on basename, and the structured layout must not quietly disable it.**

`builder.py:312` matches `name in denylist`, where `name` is the basename, and all three live denylist
entries are YARAify file names. Under `<source_id>/<basename>` the same three rules must still be denied.
**Decision: match on both** — the denylist keeps working on the basename (so the existing entries and
their recorded evidence stay valid) **and** accepts a `<source_id>/<basename>` form for new entries. A
denylist entry that matches nothing must keep warning as it does today.

**D4 — `sources=` cannot compile a file with `include`; `filepaths=` can.**

AGENT-2 measured it: `yara.compile(sources=...)` fails with `can't open include file` because it
compiles from strings and has no base directory, while `filepaths=` resolves `include` relative to the
file. This is why HC-5 mandates `filepaths=` and why the hub must still exclude
`php-malware-finder`'s whitelist files (§1 C6): a rule that only compiles with its `include` siblings
present is a rule that will not survive extraction as a standalone file.

**D5 — the published snapshot has 3 benign-corpus hits and was published anyway.**
Live v5 records `benign_malicious_verdicts: 3` in its own signed `qa` block, with
`benign_corpus_files: 42`. The published bundle therefore condemns three files the hub's own corpus
classifies as benign, and nothing stopped it. The gate's corpus check does fail a nonzero count
(`qa.py:_check_corpus`), so the hit count in the manifest came from **`Builder._qa_block()`**, which
measures the **raw rules directory** — including denylisted rules — rather than the members it actually
ships (`builder.py:786` → `:821` → `:851-857`). QA then re-measures against the shipped tar, gets 0, and
the two numbers are never compared: QA only cross-checks `rule_count` (`qa.py:698-705`).

So the manifest's `benign_malicious_verdicts` is a **number nobody verifies and everybody trusts**. With a
layered layout the divergence gets worse. The fix, mandatory in this phase:

- **one member set** feeds the build, the manifest's `qa` block, and QA — never the raw source directory;
- QA must compare **all** of `benign_corpus_files`, `benign_malicious_verdicts`, `rule_count` and
  `skipped_count` against its own independent measurement and fail on any mismatch;
- a published snapshot with `benign_malicious_verdicts != 0` must be impossible.

**D6 — QA check 5 would refuse the first structured publish, and that must not be "fixed" by loosening it.**

`qa.py:_check_delta` fails a part whose `items`/`size` drops more than `qa_max_item_drop_ratio` (0.25).
Replacing 2,017 YARAify files with a few hundred PHP/WordPress files is an ~85 % drop, and the spec's
Step 5 gate 4 explicitly wants that drop **refused unless a reason is supplied**. So the mechanism is
correct; what is missing is the documented escape hatch the *spec itself* asks for:

- a setting that exempts the `yara-rules` part from the delta floor **only** when a non-empty reason is
  given (`qa_accept_rule_drop_reason`, or equivalent);
- the reason must be recorded in the manifest's `qa` block so it is inside the signed bytes;
- it must never exempt any other part, and never exempt a drop in the fingerprint of a part that
  actually loses *detection* value without a replacement source.

AGENT-1 correctly refused to relax this gate unilaterally. Approved, with those three constraints.



## 3. Tier → namespace mapping (the client's only reliable signal)

The index carries the tier per source; the namespace carries only `<source_id>/<basename>`.

- Accept **two** namespace shapes: `"<source_id>/<basename>"` (HC-5, canonical) and, for robustness
  only, a dotted form.
- Never derive the tier from the rule name, never from a side file, never from the manifest.
- A stale `INDEX.json` (from a previous snapshot) must never contradict the rules actually installed:
  the client reads `INDEX.json` **from the same directory** the rules were extracted into.

### 3.1 CORRECTION — "unknown namespace ⇒ core" was wrong and is reversed

An earlier draft of this section said *unknown namespace ⇒ tier `core`*. The lead verified that this
is a **mass-quarantine hazard** and reversed it on 2026-11-29:

- `tier = core` is what permits **automatic quarantine** in `active` mode.
- A legacy flat pack — the live client carried **2,017** YARAify files with **no `INDEX.json`** —
  compiles every file under its bare stem, so *every* namespace is unknown. Under the old rule all
  2,017 broad upstream rules became `core`, i.e. auto-quarantine-eligible: precisely the rules the
  hub's QA gate and denylist exist to keep out.
- Reproduced by the lead: a synthetic `AgentTesla_Loader.yar` matched and resolved to
  `tier=core, auto-quarantine=True`.

**Final rule:**

| namespace | origin | tier | auto-quarantine |
|---|---|---|---|
| `pillar_builtin` | `BUILTIN_ORIGIN` | `core` | **yes** — Pillar's own rules |
| declared in `INDEX.json` | that source | its declared tier | only when `core` |
| anything else | `UNKNOWN_ORIGIN` | **`extended`** | **no** |

A second defect was found while fixing the first: built-ins were compiled with
`yara.compile(source=...)`, which puts matches in the namespace `"default"` — indistinguishable from a
third-party file, so Pillar's own webshell rules would have been downgraded to `extended` and stopped
auto-quarantining. They are now compiled as `sources={BUILTIN_NAMESPACE: BUILTIN_RULES}`. Both
directions verified after the fix.

---

## 4. File-scope split (hard rule — one file, one owner)

### AGENT-1 owns `D:\project\Pillar-hub` — branch `feat/rule-collector`

May create/modify:
- `pillar_hub/collect/__init__.py`, `pillar_hub/collect/rules/{__init__,sources,fetch,normalize,compile_check,index,collector}.py`
- `pillar_hub/collect/rules/sources.toml`
- `pillar_hub/builder.py` (YARA part only), `pillar_hub/qa.py` (new checks), `pillar_hub/settings.py`
  (new fields), `pillar_hub/collector.py` (feed enable/disable defaults)
- `tests/hub/test_rules_collector.py`, `tests/hub/test_rules_builder.py`, `tests/hub/test_rules_qa.py`
- `docs/collector-audit.md`, `docs/handoff-rules-v1.md`, `CHANGELOG.md`, `docs/hub.md`,
  `docs/security-model.md`, `deploy/hub/README.md`, `README.md`, `AGENTS.md`
- `tests/hub/fixtures/sample-yara-rules.tar.zst` (the deliverable for AGENT-2)

Must **not** touch: `pillar_common/bundle.py` (frozen), `docs/CONTRACT.md` (frozen — report a needed
change instead), `pillar_hub/publisher.py`, `pillar_hub/rules_convert.py`, `pillar_hub/cli.py`
(the lead integrates CLI wiring), `pillar_hub/_vendor/**`.

### AGENT-2 owns `D:\project\Pillar` — branch `feat/tiered-rules`

May create/modify:
- `pillar/scanner/rulepack.py` (new), `pillar/scanner/yara_engine.py`, `pillar/scanner/pipeline.py`
- `pillar/intel/hub.py` (extraction only), `pillar/config.py`, `pillar/findings_db.py`,
  `pillar/remediation/policy.py`, `pillar/api/*` (display only), `pillar/cli.py` (intel status only)
- `tests/test_rulepack.py` plus the specific test files for the behaviour changed
- `tests/fixtures/sample-yara-rules.tar.zst` (copied from the hub)
- `docs/rules-audit.md`, `docs/how-it-works.md`, `docs/admin-guide.md`, `docs/security-model.md`,
  `README.md`, `CHANGELOG.md`, `AGENTS.md`

Must **not** touch: `pillar_common/bundle.py` (byte-identical to the hub's copy, asserted by
`tests/test_contract.py`), `pillar/intel/cache.py`, `pillar/intel/scheduler.py`, `pillar/scanner/hashes.py`,
`waf/ext/**`, `cpanel/**`.

### Shared resource: nobody owns it

**Do not run `pytest` on the other repo, do not start Docker, do not run gunicorn/uvicorn on port
8410, and never edit a file in the other repository.** Each agent runs only its own repo's gate.

---

## 5. Sequencing

1. **Both agents start in parallel.** Their audits and leaf modules are disjoint by construction.
2. **AGENT-1 must produce `tests/hub/fixtures/sample-yara-rules.tar.zst` early** (it is a small
   deterministic build), because AGENT-2 needs it. AGENT-2 builds its own synthetic fixture first and
   swaps in the hub's the moment it exists; neither blocks the other.
3. AGENT-1 finishes with the tarball + `docs/handoff-rules-v1.md`. AGENT-2's final test run consumes
   both.

## 5b. Live test servers — the real definition of done

Two real servers are provided. **The lead owns every SSH action; agents must not touch them.**
They are listed here so each agent knows the code will be exercised end to end, and so the shapes
below constrain what you may build.

| Role | Address | Host | OS | What is already there |
|---|---|---|---|---|
| **Hub** | `root@207.148.76.247` | `pillar-hub` | AlmaLinux 10.2, Python 3.12.15 | `/opt/pillar-hub-src` (git, **at `1ac3a0b` = local HEAD**, clean), venv `/opt/pillar-hub/venv`, `/etc/pillar-hub/hub.env` (public keys set, `STATE_DIR=/var/lib/pillar-hub`, `WEB_ROOT=/var/www/pillar-hub`, `SIGNING_KEY=/root/pillar-signing/signing.key`), `/var/lib/pillar-hub/hub.db` **12.7 MB of real feed data**, `/var/lib/pillar-hub/yara-rules/` with **2,020** YARAify files, `/var/www/pillar-hub/snapshots/v000002…v000005`, channel `stable` → **v5**. nginx installed, config valid, certs present, currently **stopped**. `pillar-hub-collect.timer` disabled. |
| **Client** | `root@45.32.109.19` | `test.gdev.site` | AlmaLinux 10.3 + **cPanel 138.0**, Python 3.12.16 | Pillar installed at `/opt/pillar` + `/usr/lib/pillar`, venv `/opt/pillar/venv`. `pillar-api`, `pillar-remediate`, `pillar-watch` **active**; `pillar-intel` inactive. `/var/lib/pillar/yara-rules/` **empty (0 files)**, no `hub/snapshots`, `PILLAR_HUB_URL=` **empty**. `PILLAR_MODE=detect-only`, `PILLAR_API_PORT=8410`. |

Consequences for the code you write:

1. **The hub already holds 2,020 upstream rules and 12.7 MB of real intel.** The new collector must
   add to that snapshot, not replace the intel parts. `items` on `hashes.sha256` will be large; the QA
   delta check (check 5) compares against v5, so the YARA part going from 2,020 → a few hundred files
   is a **deliberate drop**, and must not trip the 20 % regression gate as an accident — that gate is
   about rules, and the spec's Step 5 gate 4 wants the drop *explained*, not silently allowed.
2. **The client has zero rules today and no hub URL.** So the client must keep working when
   `yara-rules/` is empty and `INDEX.json` is absent (spec Step 2, first bullet) — that is not
   hypothetical, it is the current production state of the test box.
3. **`PILLAR_HUB_URL` is the one setting that arms the whole feature.** Whatever `rulepack.py` needs
   must be derivable from what `HubClient` already installs; do not add a setting that requires
   hand-editing a file on the client.
4. The client's rules directory is `/var/lib/pillar/yara-rules/` and **`YaraEngine` currently globs
   only `*.yar` at the top level** (`sorted(rules_dir.glob(pattern))`, non-recursive). Per-source
   subfolders will therefore be invisible unless the engine changes. This is the single most
   important client-side defect to get right; AGENT-2 must make loading recursive (or drive it from
   `INDEX.json` explicitly) while keeping the built-in rules always compiled.

The end-to-end proof the lead will run, and which both halves must support:

```
hub:   collect --only rules -> build -> qa -> sign -> publish     (on 207.148.76.247, nginx serving)
client: PILLAR_HUB_URL set -> pillar intel sync -> rules land in per-source subfolders
        -> scan a synthetic file containing PILLAR-TEST-MARKER
        -> finding carries rule_source, rule_tier, rule_license
```

## 6. Deviation report — required from each agent

Each agent writes its final report **in Indonesian** with these numbered sections, and **quotes real
command output**, exactly as `AGENTS.md` demands:

1. Apa yang dibangun, dan penyimpangan dari spec (listen every C-number from §1 above you hit).
2. Tabel audit ringkas dan apa yang dihapus (AGENT-1) / temuan audit, terutama soal flatten saat
   ekstraksi (AGENT-2).
3. Hasil QA terhadap korpus benign: jumlah file dipindai, jumlah hit, rule yang dikeluarkan.
4. Perubahan perilaku default dan cara mengembalikannya.
5. Hasil tes: jumlah sebelum dan sesudah (real numbers from §1 C2/C3).
6. Pertanyaan terbuka untuk manusia (lisensi, sumber tambahan).

**"Selesai" berarti output perintah ditempel, bukan klaim.** An agent that reports done without the
gate output has not finished, and the lead will re-run the gate and reject the work.
