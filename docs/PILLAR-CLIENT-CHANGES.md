# What changes in the Pillar client now that data comes from the hub

**Audience:** a session working in `D:\project\Pillar`
**Ground truth:** the hub repo `D:\project\Pillar-hub` and the live hub at `https://207.148.76.247/`
**Verified against:** Pillar `a40c652`, live bundle **v2**

---

## 1. The change in one sentence

A Pillar server used to **fetch data itself** from abuse.ch / OTX / YARAify using its own API keys.
It now **downloads one signed file set** from the hub and keeps **no upstream credentials at all**.

That is the whole change in direction. Everything below follows from it.

```
BEFORE                                  NOW
------                                  ---
pillar-intel.service                    pillar-intel.service
  ├─ MalwareBazaarClient(key)  ─┐         └─ HubClient
  ├─ OtxClient(key)            ─┼─► GET https://hub/channels/stable.json
  ├─ UrlhausClient(key)        ─┤    GET manifest.json + manifest.sig  → verify ed25519
  └─ YaraifyClient()           ─┘    GET each part                     → verify size + sha256
       ↓                                   ↓
  IntelCache + yara-rules/            IntelCache + yara-rules/ + waf-rules/ + ml/
```

No key. No abuse.ch rate limits per server. No code release to fix a rule.

---

## 2. What the hub actually sends

This is the **real manifest from the live hub**, not a design sketch. A client receives exactly these six
artifacts:

| Artifact | File | Live size | Contains |
|---|---|---|---|
| SHA-256 hashes | `hashes.sha256.bin.zst` | 9 B (empty) | sorted raw 32-byte digests, zstd |
| SHA-1 / MD5 | `hashes.sha1.bin.zst`, `hashes.md5.bin.zst` | optional | same, only when upstream has them |
| IOCs | `iocs.jsonl.zst` | 9 B (empty) | one JSON line per indicator, **original source preserved** |
| YARA rules | `yara-rules.tar.zst` | **866 KB · 2,017 rules** | flat tar of `.yar` files |
| WAF rules | `waf-rules.json` | 5,271 B · **21 rules** | same schema as `waf/rules/builtin.json` |
| WAF rules (C ext) | `waf-rules.txt` | 1,926 B · 21 rules | `id\|severity\|sources\|pattern` line format |
| Seed ML model | `ml-supervised.json` | 73,130 B · 2,742 features | `SupervisedModel` JSON |

Plus `manifest.json` (signed, closed schema) and `manifest.sig` (raw 64-byte ed25519).

The hash and IOC parts are **empty today** only because no abuse.ch or OTX key is configured on the hub yet.
They will fill in once `PILLAR_HUB_MALWAREBAZAAR_AUTH_KEY` and `PILLAR_HUB_OTX_API_KEY` are set on the hub —
**not** on any client. That is the point.

---

## 3. What the client must change — five concrete items

### 3.1 Stop requesting upstream feeds, and stop requiring keys

In `hub` mode the standalone clients must not be constructed. This is already implemented and must stay that
way: `pillar/intel/scheduler.py` builds the hub client and then **skips every standalone job**
("hub mode is exclusive — the hub already ran these feed clients").

Consequences to enforce everywhere:

- `PILLAR_MALWAREBAZAAR_AUTH_KEY` and `PILLAR_OTX_API_KEY` become **optional in hub mode**. A server with
  neither key set must start cleanly and still detect malware. Today `MalwareBazaarClient.__init__` fails
  without a key, so any code path that still constructs it in hub mode is a bug.
- Nothing under `pillar/intel/` may call abuse.ch/OTX when `intel_source == "hub"`.
- The WHM/cPanel plugin's "needs a key" messaging must not demand keys on a hub-mode server.

### 3.2 Every artifact the hub ships must be read from where the hub put it

This is the **one item that is actually broken today**, and it is a data-path disconnect, not a missing
feature.

`HubClient._apply_waf_and_ml()` installs the artifacts here:

```
<state_dir>/waf-rules/builtin.json      ← waf-rules.json from the bundle
<state_dir>/waf-rules/pillar.rules      ← waf-rules.txt (C extension)
<state_dir>/ml/supervised.json          ← ml-supervised.json
<state_dir>/yara-rules/                 ← extracted YARA tar
```

But the agents read them from somewhere else:

| Artifact | Hub writes to | Agent reads from | Match? |
|---|---|---|---|
| YARA rules | `<state>/yara-rules/` | `settings.resolved_yara_rules_dir` = `<state>/yara-rules` | ✅ |
| ML model | `<state>/ml/supervised.json` | `settings.resolved_ml_model_path` = `<state>/ml/supervised.json` | ✅ |
| **WAF rules** | `<state>/waf-rules/builtin.json` | **`_waf_rules_dir()`** → `<repo>/waf/rules`, `pillar/waf/rules`, `/opt/pillar/waf/rules` | ❌ **NO** |

So on a hub-mode server: the hub ships 21 WAF rules, `HubClient` stores them, and **the WAF engine keeps
loading the copy that shipped in the package**, because `_waf_rules_dir()` only looks in the install tree and
never consults the state directory.

```python
# pillar/api/deps.py:41 — today
def _waf_rules_dir() -> Path:
    here = Path(__file__).resolve()
    candidates = (
        here.parent.parent.parent / "waf" / "rules",   # <repo>/waf/rules
        here.parent.parent / "waf" / "rules",          # <repo>/pillar/waf/rules
        Path("/opt/pillar/waf/rules"),                 # installed layout
    )
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
```

**Required change:** `_waf_rules_dir()` must check the **state directory first**, then fall back to the
packaged copy. A hub-installed pack must win over the shipped one — otherwise a WAF rule fix published as
data still needs a code release, and the hub achieves nothing for WAF rules.

```python
def _waf_rules_dir(settings: Settings) -> Path:
    # Hub-installed rules first: a data release must beat the packaged copy.
    hub_dir = settings.resolved_state_dir / "waf-rules"
    if (hub_dir / "builtin.json").is_file():
        return hub_dir
    ...  # existing candidates as the fallback
```

The same rule applies to the **C extension**: it must be pointed at
`<state>/waf-rules/pillar.rules` via `pillar_waf.rules_path`, with the packaged
`waf/ext/rules.sample.txt` as the fallback. Both the PHP sensor and the extension load their rules at
process start, so this couples to §3.3.

Also check `pillar watch` (`pillar/cli.py`) and `pillar waf inspect` use the same resolver — a second copy
of this lookup is how the two services drift apart.

### 3.3 A published change must take effect without a restart

Acceptance criterion 4, and it is **red for the API service**.

| Service | Reloads rules? |
|---|---|
| `pillar watch` | ✅ yes — `RULES_RELOAD_SECONDS = 60.0`, reloads `Scanner` + `YaraEngine` |
| `pillar api` (`pillar/api/deps.py`) | ❌ **no** — `YaraEngine` built once at line 182, `Detector` at line 198, no reload anywhere in `pillar/api/*.py` |

On a server whose WAF runs as the API service, a hub publish reaches disk and nothing picks it up until
`systemctl restart pillar-api`.

Fix: give `AppState` a reload that rebuilds `Scanner.reload(...)` plus the `Detector` from the resolved WAF
dir and model path, on the same monotonic-timer pattern `pillar/cli.py` already uses (lines 339–350), with
`HubClient.on_activate` forcing an immediate reload after a successful sync. Keep the old objects serving if
a rebuild raises — fail-open on the request path.

---

## 4. What must NOT change

- **`standalone` stays the default and keeps working untouched.** Every existing test must stay green with
  no new dependency. `PILLAR_INTEL_SOURCE=standalone` must behave exactly as it does today.
- **Provenance is preserved.** `IntelCache.source` keeps `malwarebazaar` / `otx` / `yaraify`, never `hub`.
  The hub ships the original source per indicator for this reason; relabelling makes `counts_by_source()` and
  the WHM feed-health page lie.
- **Fail-open.** Hub unreachable → keep the last good snapshot, log a redacted warning, `sync()` returns
  `-1`, scanning/WAF/quarantine keep working. A data server must never take a site down.
- **Reject on write, accept on read.** Rollback (`version <= installed`), expiry, unknown schema and a
  too-new `min_client_version` are all refused; a tampered or wrongly-signed bundle leaves
  `installed_version` unchanged and the previous snapshot active. Already verified against the live hub.
- **No upstream key on the client, ever.** If a key is found in a hub-mode server's config, it is dead
  weight that should be removed, not a fallback path.

---

## 5. Unchanged client surface (so nobody "fixes" what works)

Already built and verified against the live hub — do not redo:

| Piece | State |
|---|---|
| `pillar/intel/hub.py` (`HubClient`) | ✅ works: sync, staging, atomic swap, `record_feed_file`, prune |
| `pillar_common/bundle.py` | ✅ SHA-256 identical to the hub's copy — it is a **frozen wire format** |
| `pillar/intel/scheduler.py` | ✅ exclusive hub job |
| `pillar/config.py` | ✅ `intel_source`, `hub_url`, `hub_pubkeys`, `hub_channel`, `hub_token`, `hub_interval_minutes`, `hub_max_stale_hours`, `hub_enabled` |
| `pillar/intel/cache.py` delete API | ✅ `delete_values`, `delete_older_than`, `delete_source`, `delete_values_for_source` |
| `Scanning.reload()` / `pillar watch` timer | ✅ |
| `pyproject.toml` `hub` extra | ✅ `cryptography`, `zstandard`, optional |
| Docs + env example | ✅ six `PILLAR_HUB_*` settings documented |

**Live proof:** a real `HubClient` pulled `https://207.148.76.247/` over the public internet, verified the
ed25519 signature, installed v2 (8 parts, 866 KB YARA), `health: {installed: true, stale: false, version: 2}`.
Wrong pinned key → `sync: -1`, `installed: 0`. Tampered part → `sync: -1`,
`part waf-rules-c size mismatch`.

---

## 6. Checklist

Ordered by what unlocks the most. Keep file scopes disjoint (`AGENTS.md` §2).

| # | Change | Files | Why it matters |
|---|---|---|---|
| 1 | Hub path for WAF rules: `_waf_rules_dir()` checks `<state>/waf-rules` first, packaged copy as fallback; C extension + PHP sensor pointed at `pillar.rules` | `pillar/api/deps.py`, `pillar/cli.py`, `waf/**` config | **Today the hub's 21 WAF rules are downloaded and ignored** |
| 2 | API hot reload: `AppState` reload on a timer + `on_activate`; keep serving old rules if rebuild fails | `pillar/api/deps.py`, `pillar/api/app.py` | Criterion 4 is red for `/scan` |
| 3 | Make the two upstream keys genuinely optional in hub mode; audit nothing constructs them | `pillar/intel/scheduler.py`, `pillar/config.py`, `cpanel/**` messaging | Otherwise a hub server still "needs" keys it must not have |
| 4 | Hub integration tests in `tests/integration/` (currently **0** hub coverage): no-key detect, removed hash + new rule picked up, tampered/wrong-key rejected, hub-down keeps scanning | `tests/integration/**` | Locks in criteria 1–3 |
| 5 | Docs: `AGENTS.md` mentions the hub only **3 times** despite its own standing rule; `README.md` still implies every server needs abuse.ch/OTX keys | `AGENTS.md`, `README.md`, `docs/**` | The value proposition is invisible in the docs |

## 7. Validation

```powershell
cd D:\project\Pillar
.\.venv\Scripts\python.exe -m pytest -o addopts= --ignore=tests/integration
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m mypy pillar pillar_common
```

Then the full suite including integration before calling the phase green. Paste the output — "done" means
output in this repo (`AGENTS.md` §4).

The test that proves item 1: point a client at a hub snapshot carrying a WAF rule the packaged copy does not
have, sync, then assert `pillar waf inspect` sees that rule **without** touching the install tree.

The test that proves item 2: start the API with rule set A, scan (CLEAN), swap in rule set B, wait past the
reload interval, scan again (MALICIOUS) — no restart between.

## 8. Reference

| | |
|---|---|
| Hub repo | `https://github.com/FosterG4/Pillar-Hub` |
| Live dev hub | `https://207.148.76.247/` (self-signed cert) |
| Channel pointer | `https://207.148.76.247/channels/stable.json` → `{"latest":2,"manifest":"snapshots/v000002-…/manifest.json"}` |
| Bundle contract | `D:\project\Pillar-hub\docs\CONTRACT.md` §1–2 |
| Security model | `D:\project\Pillar-hub\docs\security-model.md` |
| Current snapshot | v2, `expires_at 2026-12-05T09:11:37Z`, 2,017 YARA · 21 WAF · seed model |
