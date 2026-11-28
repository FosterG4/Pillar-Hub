# Handoff — tiered YARA rule collection, version 1

**Audience:** the Lead, AGENT-2 (the client repository), and the human owner.
**Hub side:** `D:\project\Pillar-hub`, branch `feat/rule-collector`.
**Contract:** `docs/CONTRACT.md` is frozen and **was not edited**. `H0-CONTRACT.md` §2 (HC-1…HC-5) is the
interface implemented here.

This document records what was built, **every deviation from the spec and from HC**, and what a human still has
to decide. It exists because the honest answer to "does this match the contract?" is partly "yes, and here are
the five places the contract and reality did not line up".

---

## 1. HC-1 … HC-5: what is implemented

**HC-1 — no manifest schema change.** `docs/CONTRACT.md` §1.3 is untouched, `pillar_common/bundle.py` is
untouched, and the `yara-rules` part keeps its key, `file`, `sha256`, `size` and `items`. Every new fact lives
**inside** `yara-rules.tar.zst`, exactly as HC-1 requires. The manifest's `qa` block is a free-form dict
(`bundle.py:365-379`), so it gained keys without touching the closed schema; see §4 for which.

**HC-2 — tarball layout.** Implemented:
`yara-rules/INDEX.json`, `yara-rules/NOTICE.txt`, `yara-rules/<source_id>/<original relative path>.yar`.
All members are `REGTYPE`, `mtime=0`, `uid=gid=0`, empty `uname`/`gname`, mode `0644`, sorted. No directories
as explicit members, no symlinks, no `..`, no absolute paths. Path normalisation strips a leading `./`, rejects
duplicate/empty/`.`/`..` components (H0 §2b D2 — the client will trust structure, so the writer must be
impeccable).

**HC-3 — `INDEX.json`.** `index_schema: 1`, sources sorted by `id`, files sorted by `path`,
`path = "<source_id>/<original relative path>"`, `sha256` of the file content as shipped, `generated_at` as
ISO-8601 UTC `...Z`. `NOTICE.txt` lists `id`, `repo`, `ref`, `license`, `attribution` per source, plus the
pinned-description and any per-source note.

**HC-4 — hash and IOC formats.** `hashes.sha256.bin.zst`, the sha1/md5 parts and `iocs.jsonl.zst` keep their
exact format. Hash filtering happens only on the hub. **One behavioural change** to the IOC part is described in
§4.2 and is configurable.

**HC-5 — client namespaces.** The archive is what the client namespaces from; this side only guarantees the
member names carry `<source_id>/` so the client's `"<source_id>/<basename>"` key is derivable. Verified here
that `yara-python` 4.5.4 round-trips a `/` namespace through `filepaths=`/`sources=` and reports it back on
`YaraMatch.namespace`.

---

## 2. What was built

```
pillar_hub/collect/
  __init__.py
  rules/
    __init__.py
    sources.py         load + validate sources.toml (pin enforcement, typed errors)
    sources.toml       the four pinned sources, with verified SHAs and licences
    fetch.py           pinned download, hostile-archive rejection, cache, per-rule split
    normalize.py       globstar globs, path validation, ext-vars drop, licence detection
    compile_check.py   per-file compile, duplicate-rule-name report, MemberEngine
    index.py           INDEX.json / NOTICE.txt generation, determinism helpers
    collector.py       collect_rules(): the entry point the CLI wires up
```

Supporting changes in the Lead-owned files this agent was scoped to:

| File | Change |
|---|---|
| `pillar_hub/builder.py` | structured YARA path selected when `rules/INDEX.json` exists; legacy flat path untouched; `MemberEngine` compile of the shipped member set; denylist matches **both** basename and `<source_id>/<basename>`; IOC type narrowing |
| `pillar_hub/qa.py` | member-set extraction (nested, HC-2-aware), explicit namespaced compile, all-four manifest cross-check, hard-fail on a non-empty pack that compiles nothing, `INDEX.json` requirement for a structured pack, explained-drop exemption |
| `pillar_hub/settings.py` | `rules_dir`, `ioc_types`, `qa_accept_rule_drop_reason`; `yaraify_enabled` default flipped to `False` |
| `pillar_hub/collector.py` | **unchanged** — see §4.5 |

Deliverable for AGENT-2: `tests/hub/fixtures/sample-yara-rules.tar.zst`, with a contract test file
(`tests/hub/test_rules_fixture.py`) pinning its layout, index hashes, namespaces and determinism.

---

## 3. The pinned sources, and what each really produced

All four verified against the real repositories on 2026-11-29. The `ref` values are full 40-hex commit SHAs;
`fetch.py` refuses a branch, a tag or an abbreviated SHA.

| id | repo | pin | licence recorded | what the globs really select |
|---|---|---|---|---|
| `signature-base` | `Neo23x0/signature-base` | `fffcaa4d…` | `DRL-1.1` | **12** files (not 13 — see §4.4) |
| `php-malware-finder` | `jvoisin/php-malware-finder` | `87b6d7fa…` | `LGPL-3.0` | **1** file (`data/php.yar`), which is then **rejected** — it needs an excluded include (§4.3) |
| `pressidium` | `pressidium/pressidium-yara-rules` | `3e59b432…` | `GPL-3.0` | **14** files (5 under `Commons/`, 9 top level) |
| `yara-forge-core` | `YARAHQ/yara-forge` | release `20261122`, asset sha256 `f88eb4ea…` | per-rule | one combined pack, split per rule, licence-filtered (§4.6) |

Notable: `pressidium`'s top-level files are *wrappers* that `include` the `Commons/` files. Every emitted rule
carries its source's `include` lines, so a rule whose dependency is absent is rejected by the compile check
with the compiler's own "can't open include file" — instead of being silently rewritten. That is H0 C6's
instruction ("drop it and report it") applied literally.

---

## 4. Deviations, each with its reason

### 4.1 `docs/CONTRACT.md` §1.2 still says "flat tar of `.yar` files"

`docs/CONTRACT.md:113` describes the part as *"flat tar of `.yar` files, zstd-compressed"*. HC-2 supersedes that
wording: the archive is now `yara-rules/<source_id>/…` plus two metadata files.

**This file was not edited** (it is frozen). The deviation is recorded here for the owner. Note what does *not*
change: the manifest schema, the part key, and every field the client verifies. What changes is the *inner*
layout of a tar whose internal structure the frozen contract never fully specified — HC-2 governs it. **Action
for the Lead/owner: decide whether `CONTRACT.md` §1.2's wording should be amended in a future, owner-approved
change.** Until then the frozen file and the implementation disagree in that one sentence, and this is the
record of it.

### 4.2 The `iocs` part is narrowed by default

Before: every non-hash indicator (`ipv4`, `domain`, `hostname`, `url`) was written to `iocs.jsonl.zst`.
Now: only the types in `settings.ioc_types` are, default `"url"`.

Reason (`docs/collector-audit.md` §4.2): the client's only matcher consumes hashes — `Scanner._refresh_lookup`
loads sha256/sha1/md5 and `HashLookup.check` compares file digests. Nothing anywhere compares an IP, domain or
hostname to an indicator, so those rows were payload with no consumer. On live v5 the `iocs` part is 28.3 % of
the bundle.

**Reversible in one setting:** `PILLAR_HUB_IOC_TYPES=url,domain,hostname,ipv4` restores the old behaviour.
An empty value means "hash parts only". This was explicitly approved by the Lead (H0 §2b, decision (ii)).

### 4.3 `php-malware-finder` will ship **nothing**

`data/php.yar` does `include "whitelist.yar"`, and `sources.toml` excludes the whitelists because they are
include dependencies, not standalone rules (H0 C6). With the include attached, the file cannot compile
standalone and is **rejected with that reason**.

This is the specified outcome, not a failure: H0 C6 says a rule that cannot compile standalone is dropped and
reported. The source is also **archived upstream**, so it will never receive fixes — flagged for the human in
§7.

If the owner wants PHP-malware-finder's detections, the fix is a contract change: ship the whitelist files and
have the client compile the source as a unit. That is a different bundle layout and needs HC agreement.

### 4.4 `signature-base` selects 12 files, not the 13 the spec counted

The spec (and H0 C7) counted 13. The 13th is `gen_webshells_ext_vars.yar`, which the spec's own exclude list
removes because it needs LOKI/THOR external variables. So the *kept* count is 12 — the spec's number counted the
match before the exclusion. No action; recorded so the number in this phase's report matches the code.

Also: there are **no** wordpress/cms files in `signature-base` (H0 C7), which is why WordPress coverage comes
from `pressidium`.

### 4.5 `pillar_hub/collector.py` was not modified

H0 §4 permits changing the feed enable/disable defaults there. The YARAify default was turned off in
`settings.py` instead, which is the knob the field is gated on (`collector.py:212`). No code change was needed,
and leaving the collector untouched keeps the feed tests' subject stable. `yaraify_enabled` is now `False` and
`PILLAR_HUB_YARAIFY_ENABLED=1` restores it.

### 4.6 `yara-forge-core` ships per-rule files under a synthetic name, and `ref` is the tag

Two deviations, both forced by the asset's real shape:

1. **The asset is one combined file**, `packages/core/yara-rules-core.yar` (7.7 MB, 5,078 rules), not a zip of
   per-rule files. Per-rule licence and per-rule filtering are impossible without splitting the text, so the
   collector splits rule-by-rule. A rule whose `meta` states no clear licence — including `license_url = "N/A"`,
   which is 2,064 rules — is **excluded**, per the spec's "Jika metadata lisensi hilang atau tidak jelas,
   kecualikan".
2. **HC-3 asks for a 40-hex commit `ref`.** A GitHub release is not a git ref that can be resolved without a
   second API call, so `ref` records the **release tag** and the content pin is `asset_sha256`. That is a
   *stronger* pin than a tag alone (a tag can be moved; a hash cannot). Recorded as a deviation from HC-3's
   literal wording.

Splitting is textual and conservative: a rule is a brace-balanced `rule` block, all `import` lines are copied
in front of every emitted rule, and top-level `include` lines travel with the rule so the compile check can
reject it honestly. Verified that the combined pack's four "include" matches are inside licence prose, not YARA
`include` statements — so splitting does not break a real dependency.

### 4.7 A metadata member is not a rule for counting purposes

`items` on the `yara-rules` part counts **rule files**. `INDEX.json` and `NOTICE.txt` are members but are not
counted; counting them would corrupt the manifest's `items` and every ratio derived from it (the delta gate,
the skipped-rule ratio). Asserted by `test_metadata_members_are_not_counted_as_rules`.

---

## 5. The QA gate, after this phase

Three changes, all mandatory per H0 §2b:

**D5 — one member set, and the manifest's claims are verified.** The builder now measures the benign corpus
against the **shipped member set** read back out of the archive it just built, and QA re-measures the same set
independently and compares **all four** values: `benign_corpus_files`, `benign_malicious_verdicts`,
`rule_count`, `skipped_count`. A mismatch fails. Additionally, a manifest that records
`benign_malicious_verdicts != 0` is refused outright, so a snapshot whose own rules condemn benign files can
never be signed.

The benign-corpus counters are compared only when QA measured the corpus the builder was configured with; an
explicit `corpus_dir=` override is a deliberate "measure something else" and is not comparable.

**The silent-zero path is closed.** With a structured pack, extracting to a flat directory and handing it to a
directory-globbing engine finds no top-level `.yar` files and reports "0 rules compiled" on a full pack. QA now
compiles the member set explicitly and namespaced, and **hard-fails** when the archive carries rule files but
not one compiled. An empty pack legitimately compiles the built-in rules, exactly as the client does.

**D6 — the rule-drop escape hatch.** `qa_accept_rule_drop_reason` exempts the `yara-rules` part from the item
drop floor, and only when: the reason is non-empty, the part is `yara-rules`, and the part actually breaches the
floor. Every other part is still held to the floor, so a truncated hash download is never forgiven. The reason
is written into the manifest's signed `qa` block as `accepted_rule_drop_reason`, and the gate's check note names
it.

**D7 — the denylist matches both forms.** The three live entries are YARAify basenames; they keep working under
the structured layout, and a new entry may be written `<source_id>/<basename>` to target one source's copy.

---

## 6. What AGENT-2 must know

1. **Read the member names, not the basenames.** The archive carries `yara-rules/<source_id>/<path>`. The
   client's extractor must keep the path relative to `yara-rules/`, and must validate it: reject absolute
   paths, any `..` component, symlinks and non-regular members, compare *resolved* paths against the extract
   root, and keep the existing member/size caps. Flattening is currently the only thing preventing traversal.
2. **`INDEX.json` and `NOTICE.txt` do not end in `.yar`.** A suffix filter drops them before extraction. They
   are HC-2 members and must be installed beside the rules.
3. **The fixture** is `tests/hub/fixtures/sample-yara-rules.tar.zst` — three synthetic rules across two sources,
   a real `INDEX.json`, and marker strings `PILLAR-TEST-MARKER-webshell`, `-cn`, `-eval`. It is deterministic:
   rebuilding it from its members reproduces the committed bytes, and a test enforces that.
4. **Namespace shape.** `<source_id>/<path>`; for a rule directly under a source id this is
   `<source_id>/<basename>`, which is HC-5's canonical form. `INDEX.json`'s `files[].path` is the same string.
5. **A pack may legitimately compile to fewer files than it carries.** The gate tolerates skips up to
   `qa_max_skipped_rule_ratio` (0.10) and reports the number.

---

## 7. Open questions for the human

1. **Licensing is not resolved and this phase does not resolve it.** The bundle mixes `DRL-1.1`
   (attribution mandatory), `LGPL-3.0`, `GPL-3.0`, and per-rule YARA Forge licences, into an Apache-2.0 project.
   `NOTICE.txt` records each source's terms, and `docs/security-model.md` carries the legal checklist, but
   **redistribution outside the owner's own infrastructure needs a human decision.** Nothing here claims it is
   settled.
2. **`signature-base`'s GitHub SPDX is `NOASSERTION`** while the repository carries DRL-1.1 text. Recorded as
   `DRL-1.1` with a note in `sources.toml`; a human should confirm.
3. **`pressidium` is GPL-3.0**, not the `GPL-2.0-or-later` the spec guessed (H0 C5). Recorded as `GPL-3.0`.
4. **`php-malware-finder` is archived** and ships nothing under this layout (§4.3). Keep, replace, or drop the
   source — a human call.
5. **`yara-forge` per-rule licences are heterogeneous.** 2,229 of 5,078 rules state a licence; the rest are
   excluded. Some values are full sentences or bare URLs rather than SPDX ids. A human should review what
   survives before it is distributed.
6. **`docs/CONTRACT.md` §1.2's "flat tar" wording** should be amended by the owner (§4.1). Not edited here.
7. **Sequencing.** Flipping `yaraify_enabled` to `False` and landing the new collector in the same release is
   what this phase assumes; landing the flip alone would remove 61.4 % of the bundle's payload and replace it
   with nothing (`docs/collector-audit.md` §5.1).
