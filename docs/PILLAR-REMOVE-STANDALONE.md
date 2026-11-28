# Make the hub the only data source — remove standalone mode

**Decision:** the Pillar client has **one** way to get intel: from the hub. There is no mode switch, no
optional dependency, no fallback to per-server abuse.ch/OTX fetching.

**Audience:** a session working in `D:\project\Pillar`
**Verified against:** Pillar `a40c652` · hub repo `D:\project\Pillar-hub` · live hub `https://207.148.76.247/`

---

## 1. Why this is the right call, not just a simplification

The hub already exists to be the single data authority. Keeping `standalone` alongside it means keeping:

- two code paths that both write `IntelCache` and can disagree about provenance,
- an API-key requirement per server — the thing the hub was built to eliminate,
- every abuse.ch/OTX/YARAify client, their rate limits and their tests, shipped to **every** cPanel host,
- a `PILLAR_INTEL_SOURCE` setting whose alternative is never exercised in production, so it rots.

So: delete the branch, delete the clients, delete the keys.

## 2. What the client keeps, and what it loses

| Kept | Lost |
|---|---|
| `HubClient` — the only sync path | `MalwareBazaarClient`, `OtxClient`, `UrlhausClient`, `YaraifyClient`, `MalwareBazaarBatchClient` |
| `pillar_common/bundle.py` signature verification | `pillar/intel/fetch.py` (`get_scrubbed`) — only the deleted clients used it |
| The hash/YARA/WAF/ML detection stack | `PILLAR_MALWAREBAZAAR_AUTH_KEY`, `PILLAR_OTX_API_KEY` |
| `IntelCache` (it now only ever receives hub data) | 12 settings: 2 keys, 8 feed toggles/cadences, `intel_source`, and the `hub_enabled` property |
| Fail-open behaviour when the hub is down | `PILLAR_INTEL_SOURCE` and `Settings.hub_enabled` |
| Cache, quarantine, remediation, API, plugins | the "no key configured, feed disabled" warning paths |

**Nothing about detection changes.** The client still scans hashes, YARA, WAF and ML exactly as before — it just
gets the data from one place.

---

## 3. Config: delete the mode switch, make the hub settings required

### 3.1 Remove

```python
# pillar/config.py — DELETE
malwarebazaar_auth_key: SecretStr = SecretStr("")     # line 28
otx_api_key: SecretStr = SecretStr("")                # line 29
mb_recent_interval_minutes / mb_full_interval_hours    # 46-47
otx_interval_minutes                                  # 48
yaraify_enabled / yaraify_interval_minutes            # 51-52
urlhaus_enabled / urlhaus_interval_minutes            # 53-54
mb_batches_enabled / mb_batches_kind                  # 55-56
intel_source: Literal["standalone", "hub"]            # 95
```

Also remove `Settings.hub_enabled` (line 109) — it exists only to answer "is the hub configured enough to use",
and with no alternative the answer must be a startup error, not a property.

### 3.2 Make required

`hub_url`, `hub_pubkeys`, `hub_channel`, `hub_interval_minutes`, `hub_max_stale_hours` stay. `hub_url` and
`hub_pubkeys` become **validated at startup**: a client with no hub URL or no pinned key must fail loudly at
`pillar intel sync`, not silently sync nothing.

```python
@model_validator(mode="after")
def _require_hub(self) -> Settings:
    if not self.hub_url.strip():
        raise ValueError("PILLAR_HUB_URL is required; this Pillar gets intel from a hub")
    if not self.hub_pubkeys.get_secret_value().strip():
        raise ValueError("PILLAR_HUB_PUBKEYS is required; refusing to sync unverified data")
    return self
```

Do **not** validate in the model constructor if that breaks `Settings()` in unrelated tests — validate in
`pillar/intel/scheduler.py` at hub-client construction instead and raise a clear error there. Whichever you
choose, the failure must be loud and must name the setting.

`hub_token` stays optional: access control is a hub operator's choice, and §6.4 of the design makes it Option B.

### 3.3 Dependency is no longer optional

```toml
# pyproject.toml — move out of [project.optional-dependencies]
dependencies = [
    "httpx>=0.27", "typer>=0.12", "pydantic>=2.7", "pydantic-settings>=2.3",
    "watchdog>=4.0",
    "cryptography>=42",   # ed25519 manifest verification — always needed now
    "zstandard>=0.22",    # bundle parts are zstd — always needed now
]
```

`cryptography` and `zstandard` leave the `hub` extra and become hard dependencies. **Delete the `hub` extra
entirely.** The `yara` and `api` extras stay as they are — they are about which detection/API features are
installed, not about where data comes from.

Note for the packaging consequence: `deploy/install.sh`, the RPM spec and the DEB control file must install
these unconditionally. Check `waf/ext` interplay while you are there — the C extension is unrelated to intel
and must not gain or lose a flag.

---

## 4. Code: one sync path

### 4.1 `pillar/intel/scheduler.py` (176 lines → much smaller)

Today it builds five standalone clients, guesses which are enabled from keys, and then short-circuits to the
hub. Delete the branches:

```python
class IntelScheduler:
    """Sync threat intel from the Pillar hub. That is the only source."""

    def __init__(self, settings: Settings, cache: IntelCache) -> None:
        self.settings = settings
        self.cache = cache
        http = httpx.Client(timeout=180, follow_redirects=True)
        self.hub = _build_hub(settings, cache, http)   # raises if unconfigured

    def _jobs(self):
        return [("hub", partial(self.hub.sync, min_interval=self.settings.hub_interval_minutes * 60))]
```

Keep `sync_once()`, `run_forever()` and `stop()` exactly as they are — including the
`except Exception: results[name] = -1` behaviour, which is the fail-open guarantee. Keep `_build_hub`'s key
parsing and its error messages.

**The exclusivity comment in the current code becomes the whole design.** There is no "hub mode is exclusive of
standalone" any more, because there is no standalone.

### 4.2 Delete these modules

```
pillar/intel/malwarebazaar.py
pillar/intel/otx.py
pillar/intel/urlhaus.py
pillar/intel/yaraify.py
pillar/intel/mb_batches.py
pillar/intel/fetch.py
```

`fetch.py` holds `get_scrubbed` + `FeedFetchError`. Verified consumers: `malwarebazaar.py:21`, `urlhaus.py:38`,
and two tests (`test_intel_feeds.py:172`, `test_intel.py:158`). The clients carry the abuse.ch key in the URL
path, which is why the scrubber exists — both go when they do, so `fetch.py` goes too. Re-grep before deleting
in case something new imported it.

`pillar/intel/hub.py` must keep its own URL redaction. A bearer `pillar_token` still travels in a header, and
the hub client already scrubs; keep that independent of `fetch.py`.

### 4.3 `pillar/intel/cache.py` — keep `source` meaningful

`IntelCache.indicators.source` stays. The hub ships the original upstream name per indicator
(`malwarebazaar`, `otx`, `yaraify`) and the client must store it **unchanged** — that is what makes
`counts_by_source()` and the WHM feed-health page truthful instead of reporting one synthetic `hub` bucket.

Do not "simplify" the schema now that there is one source; the column carries provenance, not transport.

---

## 5. Tests: delete the feed tests, keep the guarantees

Delete the tests that exercise code that no longer exists:

```
tests/test_intel_feeds.py        17 references to the deleted clients
tests/test_intel.py              16 references — keep only what tests the cache/import path
```

Then **replace what those tests were protecting** with hub equivalents. They were never really about
abuse.ch — they protected: rate limiting, key redaction, "a missing credential disables only its own feed",
and "a failed sync does not raise". The first two no longer apply; the last two become:

| Old guarantee | New equivalent |
|---|---|
| A missing key disables only keyed feeds | **A missing hub URL or key is a loud startup error** |
| Feed failure is caught, `sync_once` returns `-1` | **Hub unreachable → `-1`, scanning keeps working** (already covered in `tests/test_hub.py`) |
| The key never appears in a log | **The hub token never appears in a log** — add the same test, with the token in a header |
| Per-feed min intervals respected | **`hub_interval_minutes` respected; ETag makes an unchanged sync one tiny request** |

`tests/test_hub.py` (26 KB, 22 tests) already covers verification, staging, atomic swap, rollback rejection
and import. Keep all of it. Audit it for anything that constructs `Settings(intel_source=...)` and drop that
argument.

Also sweep: `tests/conftest.py` sets `malwarebazaar_auth_key=""` and `otx_api_key=""` in the `settings`
fixture — remove those fields.

---

## 6. Docs and packaging that still advertise a mode

These all describe a switch that will no longer exist and must be rewritten, not just left stale:

| File | What to change |
|---|---|
| `README.md` | Remove "every server needs an abuse.ch key"; state that a server pulls from your hub. This is the main promise of the change and today the README contradicts it. |
| `docs/hub.md` lines 14, 29–32, 49, 65, 160–165 | Delete the `PILLAR_INTEL_SOURCE` table and the "Relationship to the standalone feeds" section; hub is the only path. Keep the cache-compatibility note (old cache data stays valid). |
| `docs/install.md` lines 170, 176 | `PILLAR_HUB_URL` + `PILLAR_HUB_PUBKEYS` become required install inputs, not an optional mode. |
| `docs/security-model.md` line 109 | Drop "standalone needs no new dependency" — the dependency is unconditional now. |
| `deploy/config/pillar.env.example` lines 83–86 | Remove `PILLAR_INTEL_SOURCE` and the two upstream keys **and their comments**; add the required hub block. |
| `deploy/config/pillar.toml.example` | Same removal. |
| `deploy/tests/test_deploy.sh` | Its one reference to a removed key. |
| `AGENTS.md` | Phase status table, the settings table, the Gate line with real numbers, and the hub's place in the architecture. Its own standing rule requires this in the same commit. |
| `cpanel/whm-plugin` | The Threat-intel page must stop telling operators to enter abuse.ch/OTX keys. Show hub version, last sync and staleness instead — `HubClient.health()` already returns `{installed, stale, version, age_hours, expires_at}`. |

---

## 7. Order of work (disjoint scopes)

The parent owns `pillar/config.py`, `pillar/cli.py`, `pyproject.toml`, `README.md`. Split the rest:

| # | Agent scope | Files |
|---|---|---|
| 1 | **Settings + packaging** (parent) | `pillar/config.py`, `pyproject.toml`, `deploy/config/*`, `deploy/*.spec`, `deploy/deb/**`, `deploy/install.sh` |
| 2 | **Scheduler + delete clients** | `pillar/intel/scheduler.py`, delete the 6 modules, `pillar/intel/cache.py` (only if its docstring mentions feeds) |
| 3 | **Tests** | delete `test_intel_feeds.py`, trim `test_intel.py`, fix `tests/conftest.py`, audit `test_hub.py` |
| 4 | **Docs** | `README.md`, `docs/hub.md`, `docs/install.md`, `docs/security-model.md`, `AGENTS.md` |
| 5 | **cPanel plugins** | `cpanel/**` feed-health page |

Run 1 first (everything else imports `Settings`). 2 and 4 can then go in parallel; 3 after 2; 5 after 2.

Then still fix the two functional gaps that are independent of this removal — they are in the previous brief:

- **WAF rules are downloaded to `<state>/waf-rules/` but `_waf_rules_dir()` never looks there**, so the hub's
  21 WAF rules arrive and the packaged copy is used instead.
- **`pillar/api/deps.py` builds `YaraEngine` once** and never reloads, so a published rule change needs a
  restart of `pillar-api`.

Removing standalone makes both of these **more** important, not less: with no fallback path, the hub is the
only way any rule ever reaches a server.

---

## 8. What must still hold afterwards

Even with one source, these are not negotiable:

1. **Fail-open.** Hub unreachable → previous snapshot keeps working, warning logged, `sync()` returns `-1`.
   Scanning, WAF and quarantine never stop.
2. **Verified or refused.** Wrong key, tampered part, expired manifest, rollback → refuse, keep the last good
   snapshot. Already proven live: wrong key → `sync: -1`, `installed: 0`.
3. **Provenance preserved** in `IntelCache.source`.
4. **No secret in any log** — now the hub token instead of the abuse.ch key.
5. **Startup is loud.** A missing `PILLAR_HUB_URL` or `PILLAR_HUB_PUBKEYS` must fail with a message naming the
   setting, at install time where possible — not silently sync nothing for a week.

## 9. Validation

```powershell
cd D:\project\Pillar
.\.venv\Scripts\python.exe -m pytest -o addopts= --ignore=tests/integration
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m mypy pillar pillar_common
```

Plus:

```powershell
.\.venv\Scripts\python.exe -m pytest -o addopts=          # full, incl. integration
bash deploy/tests/test_deploy.sh                          # installer still works
```

Prove the removal is complete:

```powershell
# must return nothing:
Select-String -Path pillar\**\*.py -Pattern "MalwareBazaarClient|OtxClient|UrlhausClient|YaraifyClient|PILLAR_INTEL_SOURCE"
# must fail with a clear message, not a silent no-op:
$env:PILLAR_HUB_URL=""; pillar intel sync
```

## 10. Migration note for operators

Removing a setting is a breaking change, so `docs/hub.md` needs a short migration block: a server that was
running `standalone` must be pointed at a hub before upgrading, and its abuse.ch/OTX keys **deleted** from
`/etc/pillar/pillar.env` afterwards. Keys that stay in the file are now dead weight and a needless secret to
protect.
