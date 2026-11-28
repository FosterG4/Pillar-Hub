# PILLAR-REMOVE-STANDALONE-AGENTS.md — remove standalone mode from the Pillar client

**Repo to change:** `FosterG4/Pillar` (the client). Nothing in `Pillar-Hub` changes except one doc (section 12).
**Verified against:** Pillar `a40c652`. Line numbers below come from that commit; re-grep before editing.
**Read first:** `docs/ECOSYSTEM.md` (`PILLAR-ECOSYSTEM-AGENTS.md`) and Pillar's own `AGENTS.md`. Its rules apply:
one phase at a time, disjoint file scopes, the parent owns `pillar/cli.py`, `pillar/config.py`, `pyproject.toml`,
`README.md`, and **"done" means pasted command output**.

---

## 1. The decision, in plain words

The owner wants **one** way for a Pillar server to get threat data: **from the hub**.

- Delete standalone mode. No mode switch. No per-server abuse.ch / OTX / YARAify fetching. No feed API keys on a cPanel server.
- Pillar stays the **client**: it scans, runs the WAF and the antivirus logic. The **hub** owns collecting malware/virus data.
- Detection logic does **not** change. Only where the data comes from changes.

**Definition of done:** a fresh install and an upgrade from a standalone-era server both end up syncing only from the hub,
no standalone code or setting remains, a server with an old config is migrated safely, and the grep and test checks in
section 9 all pass.

---

## 2. Why (grounded in the code)

- Standalone means every server holds feed keys, polls upstream itself, and ships five feed clients plus their tests.
- Two code paths write the same `IntelCache` and can disagree. `PILLAR_INTEL_SOURCE=standalone` is the **default**, so
  anyone who forgets the hub setting silently keeps the old behaviour.
- Two defects found while preparing this brief make the old path actively harmful once the hub exists. They are
  **part of this work**, not optional (section 4).

---

## 3. Starting state: everything standalone that exists today

### 3.1 Code (`pillar/`)
| File | What |
|---|---|
| `pillar/config.py` L28-29 | `malwarebazaar_auth_key`, `otx_api_key` |
| `pillar/config.py` L46-48 | `mb_recent_interval_minutes`, `mb_full_interval_hours`, `otx_interval_minutes` |
| `pillar/config.py` L51-56 | `yaraify_enabled`, `yaraify_interval_minutes`, `urlhaus_enabled`, `urlhaus_interval_minutes`, `mb_batches_enabled`, `mb_batches_kind` |
| `pillar/config.py` L95, L109-118 | `intel_source` (default `"standalone"`), property `hub_enabled` |
| `pillar/intel/scheduler.py` (196 lines) | builds all five clients, then branches on `intel_source`; `_jobs()` has the per-feed jobs |
| `pillar/intel/malwarebazaar.py` (132), `otx.py` (90), `urlhaus.py` (127), `yaraify.py` (115), `mb_batches.py` (151) | the five feed clients |
| `pillar/intel/fetch.py` (47) | `get_scrubbed`, `FeedFetchError` (only the feed clients need it) |
| `pillar/logging_setup.py` L22-23 | `SecretRedactingFilter` reads `malwarebazaar_auth_key` and `otx_api_key`. **Missed by the hub's draft.** Removing the fields without fixing this raises `AttributeError` at startup. |
| `pillar/cli.py` L520-537 | `pillar intel sync --only` help text names `yaraify_rules,urlhaus_urls,mb_batch_hourly` |
| `pillar/cli.py` L540-553 | `pillar intel status` reads feed files named `yaraify_rules`, `urlhaus_urls` |
| `pillar/api/app.py` ~L708 | `_intel_payload` iterates the same two feed names |
| `pillar/intel/hub.py` docstring L31-32, L581-585, L663-666 | says the hub deps are an "optional extra"; imports `zstandard` lazily with an "optional extra" error |

### 3.2 Packaging and config
| File | What |
|---|---|
| `pyproject.toml` | `hub = ["cryptography>=42", "zstandard>=0.22"]` is an **optional** extra; comment says "standalone installs need no new dependency" |
| `deploy/install.sh` L316, L319 | installs `[api,yara]` **without** `hub` (see B2) ; L566-567 prints the two key variables |
| `deploy/rpm/pillar.spec` L109-115 | installs `.[api,yara,hub]` |
| `deploy/deb/debian/postinst` L81-89 | installs `.[api,yara,hub]` |
| `deploy/deb/debian/control` | one matching line |
| `deploy/config/pillar.env.example` L12-18, L26-40, L82-93 | keys, cadences, feed toggles, the `PILLAR_INTEL_SOURCE` block |
| `.env.example`, `deploy/config/pillar.toml.example` | same settings |
| `deploy/systemd/pillar-intel.timer` L9-10 | comment about abuse.ch limits |
| `deploy/tests/test_deploy.sh`, `deploy/README.md` | references to the removed settings |

### 3.3 Tests
| File | What |
|---|---|
| `tests/conftest.py` L15-16 | `settings` fixture passes `malwarebazaar_auth_key=""`, `otx_api_key=""` |
| `tests/test_intel_feeds.py` (331 lines) | tests the feed clients |
| `tests/test_intel.py` (290 lines) | L18-115 `TestIntelCache` (**keep**); L116-290 `TestMalwareBazaarClient`, `TestOtxClient`, `TestSchedulerIntervals` (**delete**) |
| `tests/test_hub.py` L302-311, L636-649 | uses `intel_source="hub"`; L636-638 asserts the default is `"standalone"` |
| `tests/test_remediation.py` L21-24 | tests secret redaction using `malwarebazaar_auth_key` |

### 3.4 Docs (lines matching the removed settings, `abuse.ch` or `standalone`)
`docs/install.md` (37), `docs/how-it-works.md` (28), `docs/troubleshooting.md` (21), `docs/hub.md` (12), `README.md` (12),
`docs/admin-guide.md` (10), `docs/security-model.md` (3), `deploy/README.md` (2), `.github/copilot-instructions.md` (1), `AGENTS.md`.

### 3.5 What is **not** affected (checked)
The WHM plugin's Threat-intel page (`cpanel/whm-plugin/.../templates/intel.tmpl`) shows cached counts, feed sync state and
artifacts. **It does not ask operators for keys** (grep found no key/abuse.ch text anywhere in `cpanel/`), contrary to
the hub's draft. Only an optional hub-health display is worth adding (WP6).

---

## 4. Blockers that must be fixed as part of this work

### B1. The hub client never removes old YARA files (reproduced)
`HubClient._extract_yara` writes `destination / name` into `<state>/yara-rules/` and never deletes anything.
Reproduction (run against `a40c652`): install snapshot v1 (`A.yar`, `B.yar`) into a directory that already contains an old
`RANSOMWARE.yar`, then install v2 (`A.yar` only):
```
after v1: ['A.yar', 'B.yar', 'RANSOMWARE.yar']
after v2: ['A.yar', 'B.yar', 'RANSOMWARE.yar']
B.yar (withdrawn by hub) still on disk : True
RANSOMWARE.yar (old standalone leftover) still on disk: True
```
Why it is serious: `YaraEngine` compiles **every** `*.yar` in that directory. So
1. a rule the hub removes (a false positive, a denylisted upstream rule) **keeps running on every client forever**;
2. a server upgraded from standalone still has ~2,000 old YARAify files, including broad rules the hub's QA gate and
   `yara-rule-denylist.json` exist to keep out (`RANSOMWARE.yar` is one the hub denylisted for matching benign pages).
   The hub's false-positive protection is defeated.

**Required fix:** after a snapshot is verified, make the rules directory **exactly equal** to the snapshot's rule set.
Preferred: extract into a staging directory and swap it in atomically (`os.replace`), keeping the previous one for rollback,
so a reader never sees a half-written or mixed directory. Add tests: removed rule disappears; leftover file from an older
source disappears; a failed extraction leaves the previous directory intact; `YaraEngine` never sees a mixed state.

### B2. `install.sh` does not install the dependencies hub mode needs
`deploy/install.sh` installs `[api,yara]`, but `cryptography` and `zstandard` are only in the optional `hub` extra. On that
path the scheduler logs "hub mode needs the 'hub' extra" and **no intel syncs**. (RPM and DEB do install `hub`.)
**Fix:** make both hard dependencies (WP1). Then every install path is correct by construction.

### B3. Secret redaction depends on the removed fields
Described in 3.1. Replace with `hub_token` (and keep `api_token`). Add a test that the hub token never appears in a log
line, including in an `Authorization` header dump. The `pillar/intel/hub.py` client already scrubs its own URLs; keep that
independent of `fetch.py`.

---

## 5. Target behaviour

### 5.1 Settings (`pillar/config.py`, parent-owned)
- **Delete:** every field in 3.1's config rows, `intel_source`, and the `hub_enabled` property.
- **Keep:** `hub_url`, `hub_pubkeys` (SecretStr), `hub_channel`, `hub_token` (optional), `hub_interval_minutes`,
  `hub_max_stale_hours`.
- Old environment variables must not crash a running server: `Settings` uses `extra="ignore"`, so leftover
  `PILLAR_MALWAREBAZAAR_AUTH_KEY` etc. are silently ignored. That is intended, but see the migration step that tells the
  operator to delete them (section 7).

### 5.2 Loud failure, in the right place (**decision, confirm with owner**)
Recommended design:
- **Do not** validate the hub settings in `Settings.__init__`. `pillar scan`, `pillar watch`, the API, the cPanel hooks and
  most tests build `Settings` and must keep working with no hub configured. Detection never stops because intel is missing.
- **Do** fail loudly where intel is actually needed: constructing `IntelScheduler` / running `pillar intel sync` must raise a
  clear error that **names the missing setting** (`PILLAR_HUB_URL is required` / `PILLAR_HUB_PUBKEYS is required; refusing to
  sync unverified data`) and exit nonzero. The systemd intel unit then shows as failed instead of quietly doing nothing.
- `install.sh` must refuse to finish without a hub URL and public key(s) (the hub's own installer already refuses without its
  public keys). Provide a documented, test-only override that the deploy suite uses; do not add a user-facing "skip" mode,
  that would recreate standalone.
- A malformed `PILLAR_HUB_PUBKEYS` is an error, not a warning that continues.

### 5.3 One sync path (`pillar/intel/scheduler.py`)
```python
class IntelScheduler:
    """Sync threat intel from the Pillar hub. That is the only source."""
    def __init__(self, settings, cache):
        http = httpx.Client(timeout=180, follow_redirects=True)
        self.hub = self._build_hub(settings, cache, http)   # raises ConfigError naming the setting
    def _jobs(self):
        return [("hub", partial(self.hub.sync, min_interval=self.settings.hub_interval_minutes * 60))]
```
Keep `sync_once()`, `run_forever()`, `stop()` exactly, including `except Exception: results[name] = -1`. That is the
**fail-open** guarantee: hub unreachable or snapshot rejected means the previous snapshot keeps working and nothing crashes.

### 5.4 Feed names after removal
The only feed names that will exist are the ones `HubClient` records (`"hub"` in `sync_state`, artifacts such as
`hub_yara_rules`; **enumerate the rest from `_apply_waf_and_ml`**, L515-557, and use exactly those). Update
`pillar intel sync --only`, `pillar intel status`, and `_intel_payload` to use them. Do not leave the dead names
`yaraify_rules` / `urlhaus_urls` in any list.

### 5.5 Dependencies (`pyproject.toml`, parent-owned)
Move `cryptography>=42` and `zstandard>=0.22` into `dependencies`. **Delete the `hub` extra.** Keep `yara` and `api` extras
(they select features, not a data source). Change RPM spec and DEB postinst from `.[api,yara,hub]` to `.[api,yara]` (pip only
warns about an unknown extra, so a stale `hub` would hide the mistake). Replace the lazy "optional extra" imports and
error messages in `pillar/intel/hub.py` with normal imports.

### 5.6 `pillar_common`
Untouched. `pillar_common/bundle.py` is byte-identical to the hub's copy and must stay that way.

---

## 6. Behaviour that must still hold (non-negotiable)
1. **Fail-open.** Hub down, bad signature, tampered part, expired manifest, rollback attempt: keep the last good snapshot,
   log a redacted warning, `sync()` returns `-1`. Scanning, WAF and quarantine never stop.
2. **Verified or refused.** Wrong key or tampered data is never installed (already proven live by the authors).
3. **Provenance preserved.** `IntelCache.source` keeps the original names (`malwarebazaar`, `otx`, ...). Do not simplify the schema.
4. **No secret in any log.** Now: the hub bearer token.
5. **Nothing leaves the server.** No telemetry added.

---

## 7. Migration of an existing standalone server (design this, then test it)

Order matters: **never delete legacy data before a hub snapshot has been verified and installed**, or a server could be left
with no rules. Do it automatically, idempotently, and log it, on the **first successful hub sync**:

1. Delete the legacy feed artifacts directory (`resolved_feeds_dir`, URLhaus files) and legacy YARAify files (B1 makes the
   rules directory equal to the snapshot, which covers this).
2. Remove `sync_state` / `feed_files` rows for dead feed names (`mb_recent`, `mb_full`, `otx`, `yaraify_rules`,
   `urlhaus_urls`, `urlhaus_clamav`, `mb_batch_*`). Otherwise `/status` and the WHM page show stale feeds forever.
3. Indicators: `HubClient._withdraw_unmentioned` already deletes cached rows for every **source named in the manifest** that
   the snapshot no longer carries (verified by reading the code). Rows from a source the manifest does **not** name stay.
   Decide and implement: drop any cached source the snapshot does not cover.
4. Warn once, clearly, if `PILLAR_MALWAREBAZAAR_AUTH_KEY`, `PILLAR_OTX_API_KEY` or `PILLAR_INTEL_SOURCE` still appear in
   `/etc/pillar/pillar.env`: they are now dead weight and a secret worth deleting. Do not edit the file automatically.
5. `docs/hub.md` gets a short operator migration block: point the server at a hub first, then upgrade, then delete the keys.

Test the migration with a **real standalone-era state dir fixture** (old YARAify files, old feed rows, old indicators), not mocks.

---

## 8. Work packages (disjoint scopes, in this order)

| # | Agent | Owns (ONLY these) | Must NOT touch |
|---|---|---|---|
| 1 | **Parent: settings and packaging** | `pillar/config.py`, `pyproject.toml`, `deploy/config/*`, `.env.example`, `deploy/install.sh`, `deploy/rpm/pillar.spec`, `deploy/deb/**`, `deploy/systemd/pillar-intel.timer`, `deploy/tests/test_deploy.sh` | `pillar/intel/**`, tests, docs |
| 2 | **Scheduler and deletions** | `pillar/intel/scheduler.py`; delete `malwarebazaar.py`, `otx.py`, `urlhaus.py`, `yaraify.py`, `mb_batches.py`, `fetch.py`; `pillar/logging_setup.py`; `pillar/cli.py` L520-553 and `pillar/api/app.py` `_intel_payload` (**parent approves the cli/api edits**) | config, hub.py |
| 3 | **Hub client fixes (B1) and migration (section 7)** | `pillar/intel/hub.py`, `pillar/intel/cache.py` (only if a purge helper is needed) | scheduler, config |
| 4 | **Tests** | `tests/conftest.py`, delete `tests/test_intel_feeds.py`, trim `tests/test_intel.py` (keep L18-115), fix `tests/test_hub.py` and `tests/test_remediation.py`, new tests for B1, B3, migration, loud failure | source code |
| 5 | **Docs** | `README.md`, `docs/*.md`, `AGENTS.md`, `.github/copilot-instructions.md`, `deploy/README.md` | code |
| 6 | **cPanel (optional)** | `cpanel/whm-plugin/**` hub-health on the Threat-intel page | everything else |

Run 1 first (everything imports `Settings`). Then 2 and 3 in parallel. Then 4 (after 2 and 3). Then 5. 6 last, only if wanted.
The standing rule of this repo: **every change updates `AGENTS.md` in the same commit** (phase table, settings, gate numbers).

### Tests that replace what the deleted ones protected
| Old guarantee | New test |
|---|---|
| A missing key disables only keyed feeds | Missing `PILLAR_HUB_URL` or `PILLAR_HUB_PUBKEYS` is a loud error naming the setting; `pillar intel sync` exits nonzero; `pillar scan` still works |
| A failed feed sync does not raise | Hub unreachable returns `-1`, scanning keeps working (exists in `tests/test_hub.py`, keep) |
| The feed key never appears in a log | The hub token never appears in a log or header dump |
| Per-feed min intervals respected | `hub_interval_minutes` respected; unchanged snapshot costs one ETag request |
| (new) | B1: removed and leftover YARA rules disappear; failed extraction keeps the old directory |
| (new) | Migration from a standalone-era state dir, and it never runs before a verified snapshot |

---

## 9. Acceptance checks (paste real output)

```
# 1. Nothing standalone left in the code (must print nothing)
grep -rnE "MalwareBazaarClient|OtxClient|UrlhausClient|YaraifyClient|MalwareBazaarBatchClient|get_scrubbed|FeedFetchError|intel_source|hub_enabled|malwarebazaar_auth_key|otx_api_key|yaraify_enabled|urlhaus_enabled|mb_batches|mb_recent_interval|mb_full_interval|otx_interval|yaraify_interval|urlhaus_interval|PILLAR_INTEL_SOURCE" pillar/ tests/ deploy/ cpanel/ docs/ README.md .env.example
#    (docs may keep the migration block; list those lines explicitly and justify each)

# 2. Loud failure, not a silent no-op
PILLAR_HUB_URL="" PILLAR_HUB_PUBKEYS="" pillar intel sync ; echo "exit=$?"    # expect a message naming the setting, exit != 0
PILLAR_HUB_URL="" pillar scan /some/dir                                        # must still run

# 3. Dependencies are unconditional
python -c "import cryptography, zstandard"     # in a venv installed with only ".[api,yara]"

# 4. Gate
python -m pytest -o addopts= --ignore=tests/integration
python -m ruff check .
python -m mypy pillar pillar_common
bash deploy/tests/test_deploy.sh
```
Also required:
- the B1 reproduction in section 4 now prints `False` for both files;
- an upgrade test from a standalone-era state dir ends with only hub data and no legacy files;
- a real install on a clean host reaches a successful hub sync with **no** abuse.ch/OTX key present anywhere.
Tests must pass **with and without a `php` binary** and **with and without proxy environment variables** (two known
environment-dependence problems in the current suite).

---

## 10. Do not
- Do not add a replacement mode switch, a "legacy" flag, or a skip option for the hub check.
- Do not change detection logic (scanner, heuristics, WAF, ML), the privilege helper, `waf/ext`, or `pillar_common`.
- Do not edit the Pillar-Hub repo from here.
- Do not delete legacy data before a verified hub snapshot is installed.
- Do not "fix" a failing test by loosening it; fix the cause.
- No real credentials in tests: use `test-token-not-a-real-credential-0000`.

---

## 11. Open decisions for the owner
1. Loud-failure placement (5.2). Recommended: fail at `intel sync` and install time, not in `Settings`, so detection never depends on intel config.
2. Installer: refuse to finish without hub URL and key (recommended), with a test-only override.
3. Migration: automatic after first good sync (recommended) versus an explicit `pillar intel migrate` command.
4. Should WP6 (hub health on the WHM page) be done now?

## 12. Correction to the hub repo
`Pillar-Hub/docs/PILLAR-REMOVE-STANDALONE.md` is an earlier draft of this task. This file supersedes it. Differences: the draft
says the WHM page tells operators to enter keys (it does not), omits `pillar/logging_setup.py`, the CLI/API feed-name lists,
the `install.sh` dependency gap (B2), the YARA leftover defect (B1) and the migration (section 7), and proposes a
`Settings` validator that would make every command fail when no hub is configured (5.2). Replace the draft with this file or
mark it superseded.
