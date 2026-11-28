# E2E verification — RESULTS on the live servers

Both hosts were exercised end to end on **2026-11-29**. Everything below is a command that was run and
its real output. `PASS` = the output proves the claim.

- Hub:    `root@207.148.76.247` — AlmaLinux 10.2, nginx, `/var/www/pillar-hub`
- Client: `root@45.32.109.19` — AlmaLinux 10.3 + cPanel 138, `/opt/pillar/venv`

## Baseline (before the change)

| Fact | Value |
|---|---|
| Snapshot on the client | v5, **2,017** flat YARAify files, no `INDEX.json`, no `NOTICE.txt` |
| Rule provenance in findings | none — no `rule_source`/`rule_tier`/`rule_license` columns |
| `PILLAR_HUB_URL` | was empty; the client had never synced before this session |

## Hub side — PASS

```
collect --only rules    129 files, 1,940,088 bytes
    signature-base      12 kept / 0 rejected / 768 skipped
    php-malware-finder   0 kept / 1 rejected / 55 skipped   (needs include "whitelist.yar" — excluded per C6)
    pressidium          14 kept / 0 rejected / 3 skipped
    yara-forge-core    103 kept / 2 rejected / 4221 skipped (ESET_IIS_Group09/14: undefined PRIVATE identifier)

build   -> v000006-20261128T230833Z
    pruned 10 denied rule(s) from the shipped INDEX.json
    shipped the structured rules tree from /var/lib/pillar-hub/rules
    parts: hashes.md5 22762, sha1 6250, sha256 51050, iocs 396740,
           ml-supervised 73130, waf-rules 5271, waf-rules-c 1926, yara-rules 392196

qa      -> FIRST RUN: FAILED (correctly)
    yara_pack      pass: 121 members (119 rule files, structured layout), 119 compiled, 0 skipped
    benign_corpus  pass: 42 files scanned, 0 malicious verdicts
    size_delta     fail: part 'yara-rules' items dropped 94% (2017 -> 119), limit is 25%
                        part 'yara-rules' size dropped 55% (865977 -> 392196), limit is 25%
qa      -> SECOND RUN with PILLAR_HUB_QA_ACCEPT_RULE_DROP_REASON set: PASSED
    size_delta     pass: compared against version 5; accepted drop with a stated reason

sign    -> signed v6, public key gBxgBJSeyvq8dRDxMGgq+wr5qtgZtTjChicVk8558U4=
publish -> published v6 (channel stable)
channels/stable.json -> {"latest":6,"manifest":"snapshots/v000006-20261128T230833Z/manifest.json"}
```

The delta refusal is **the gate working as designed** (spec Step 5 gate 4), not a defect: a 94 % rule drop
must be explained. The reason is now recorded inside the signed `qa` block, so a client can see why.

## Client side — PASS

```
pillar intel sync  (against v6)
    installed 121 YARA pack file(s) (119 rule file(s))
    YARA rules directory replaced (121 file(s))
    activated snapshot v000006 (version 6, 40223 indicators); previous=v000005
    477 withdrawn indicator(s) removed for otx      <- IOC narrowing took effect

/var/lib/pillar/yara-rules/
    INDEX.json
    NOTICE.txt
    pressidium/        4 files
    signature-base/   12 files
    yara-forge-core/ 103 files
    total             119        (was 2,017 flat files)
```

| Check | Result |
|---|---|
| per-source subfolders preserved, no flattening | **PASS** — 3 source dirs + 2 metadata files |
| `INDEX.json`/`NOTICE.txt` reach the client (D1) | **PASS** — both present |
| sha256 verified against the index | **PASS** — 0 files skipped |
| namespaces `<source_id>/<basename>` | **PASS** — matches resolve to the right source |
| tier/licence/attribution in `intel status` | **PASS** — pressidium `extended`/GPL-3.0, signature-base `extended`/DRL-1.1, yara-forge-core `extended`/per-rule |
| empty dir + no index still works | **PASS** — covered by the unit suite; the live box had exactly that state for 15 h |

## Detection proof — PASS

Synthetic file `/tmp/pillartest/webshell-synthetic.php` containing `<?php @eval($_POST['cmd']); ?>`:

```
[MALICIOUS ] /tmp/pillartest/webshell-synthetic.php
    - YARA rule Detect_Eval_Usage            (source pressidium,      tier extended, license GPL-3.0)
    - YARA rule ChinaChopper_Generic         (source signature-base,  tier extended, license DRL-1.1)
    - YARA rule EXT_WEBSHELL_PHP_Generic     (source signature-base,  tier extended, license DRL-1.1)
    - YARA rule WEBSHELL_PHP_Generic_Eval    (source signature-base,  tier extended, license DRL-1.1)
    - YARA rule SIGNATURE_BASE_WEBSHELL_PHP_Generic_Eval
                                             (source yara-forge-core, tier extended, license per-rule)
    - heuristic PHP_EVAL_REQUEST: eval() over request input
```

Five rules from **three different sources**, each carrying its own source, tier and licence. That is the
whole feature, proven on a real cPanel server.

Benign control: `pillar scan benign-page.php` → `clean: 1, suspicious: 0, malicious: 0` — **PASS**.

## File-type gating — PASS

A `.png` with a PHP eval payload appended was scanned: **no external YARA matches**, only the heuristic,
and the verdict was correctly held at `suspicious` (one signal is not enough). The 119 pack rules were not
run over an image.

## Tier → policy — PASS (proved directly against the installed code)

| case | mode | actions |
|---|---|---|
| `extended` rule | `active`, `extended_action=report` | `['log']` — reported only |
| `core` rule | `active` | `['log','clean','quarantine','patch_wordpress','kill_process']` |
| confirmed hash | `active` | `['log','clean','quarantine','patch_wordpress','kill_process']` |
| `extended` rule | `active`, `EXTENDED_ACTION=quarantine` | full remediation (operator opt-in) |
| `extended` rule | `detect-only` (live setting) | `['log']` |

## Persistence and API — PASS after a service restart

DB migration is additive on the **live** 7-row database:
`rule_source`, `rule_tier`, `rule_license` added as nullable columns, all 7 pre-existing rows intact.
A real finding persisted with provenance: `('...webshell-synthetic.php','malicious','pressidium','extended','GPL-3.0')`.

`/intel` → `rule_pack: {installed: true, rule_files: 119, sources:[3 with tier+license]}`
`/findings` → each record carries `rule_source`, `rule_tier`, `rule_license`.

### A deployment-order defect found here, not a code defect

Both API endpoints first looked **empty/broken** (`rule_pack: None`, no provenance on findings). The cause
was that `pillar-api` had been running since `2026-11-28 15:14` while the new code was installed at
`2026-11-29 06:10` — a 15-hour-stale process. `systemctl restart pillar-api pillar-watch pillar-remediate`
fixed both. Worth recording: **an upgrade must restart the units**, exactly the `AGENTS.md` lesson that "an
installer can exit 0 and still be wrong".

## Outstanding / for a human

1. **Licensing is NOT resolved.** The bundle mixes DRL-1.1, LGPL-3.0, GPL-3.0 and per-rule licences into
   an Apache-2.0 project. `NOTICE.txt` says so explicitly. Needs legal review before distribution outside
   the owner's own infrastructure.
2. **`pressidium` lost 10 of its 14 files** to the denylist, because YARA `include` copies the over-broad
   rules into every including file. 119 rules instead of 129. If that is too aggressive for the product,
   the alternative is a two-tier corpus gate (hard-fail hub rules, warn upstream rules) — a decision, not
   a bug fix.
3. **`php-malware-finder` ships nothing** (needs its whitelist `include`; the repo is also archived).
4. **All three hub sources are tier `extended`.** Nothing is `core`, because `core` requires a zero-hit
   proof against a corpus that is 42 synthetic files, and claiming it would be exactly the kind of
   unverified claim this phase exists to remove.
