# HANDOFF to the Pillar agent — client-side work (H4, H5, H6)

> **Status: the hub side is DONE and pushed.** `https://github.com/FosterG4/Pillar-Hub`, branch `main`.
> Gate: **295 tests pass**, `ruff check .` clean, `mypy` clean across 12 source files. The full lifecycle
> (`keygen → build → qa → sign → publish → status → rollback`) has been run end to end, including the negative
> cases: a tampered part is refused, publishing with no pinned key is refused, and a refused publish does not
> move the channel pointer.
>
> This document is the brief for the work that belongs in the Pillar repo. Nothing here is speculative — the
> bundle format, the verification library and the published web-root layout all exist and are tested.

The hub is built in **this** repo (`Pillar-Hub`). The **client** side is not: it
belongs in `https://github.com/FosterG4/Pillar`, because that is the code that
ships to cPanel servers. This document is the contract for that work.

Read in this order:

1. `PILLAR-HUB-AGENTS.md` §5 (client changes) and §3.1 (manifest) — the design.
2. `D:\project\Pillar\AGENTS.md` — the repo's working rules. They apply and are
   not optional: one phase at a time, disjoint file scopes, parent owns
   `pillar/cli.py` / `pillar/config.py` / `pyproject.toml` / `README.md`, and
   **"done" means pasted command output**.
3. `docs/CONTRACT.md` in this repo, §1–2 — the frozen bundle format and the
   verification API. The client must implement *that* schema, not a variant.
4. `pillar_common/bundle.py` in this repo — already written and tested (538
   lines). **Vendor it**, do not reimplement it (see §1 below).

**Do not modify this repo to make the client work.** If the format genuinely
cannot work client-side, message the hub agent and change the contract first.

## 0. What the hub actually publishes (verified output)

This is the exact shape a client will poll, from a real publish:

```
web/channels/stable.json
  {"latest":1,"manifest":"snapshots/v000001-20261128T050813Z/manifest.json"}

web/snapshots/v000001-20261128T050813Z/
      1138  manifest.json          <- signed, canonical JSON
        64  manifest.sig           <- raw ed25519 over the manifest bytes
         9  hashes.sha256.bin.zst
         9  iocs.jsonl.zst
     73148  ml-supervised.json
      5273  waf-rules.json         <- same schema as waf/rules/builtin.json
      1928  waf-rules.txt          <- C extension line format
        19  yara-rules.tar.zst
```

A real manifest, from that run (`jq`-pretty for reading; on the wire it is
compact and sorted):

```json
{"channel":"stable","created_at":"2026-11-28T04:52:51Z","expires_at":"2026-12-05T04:52:51Z",
 "min_client_version":"0.1.0","parts":{"hashes.sha256":{"file":"hashes.sha256.bin.zst","items":0,
 "sha256":"6fb8…44cbd","size":9},"iocs":{…},"ml-supervised":{"items":2742,…},
 "waf-rules":{"items":21,…},"waf-rules-c":{…},"yara-rules":{…}},
 "previous":null,"qa":{"benign_corpus_files":42,"benign_malicious_verdicts":0,…},
 "schema":1,"sources":{…},"version":1}
```

Note `qa` is **inside the signed bytes**: the benign-corpus measurement is part
of what the signature covers, so a client is never trusting an unauthenticated
claim. Your client can assert on it.

---

## 1. What already exists that you should reuse

This repo has a working, tested bundle library. The cleanest path is to **move
`pillar_common/bundle.py` into the Pillar repo as `pillar_common/bundle.py`** (or
vendor it verbatim as `pillar/intel/bundle.py`) so both sides share one
implementation of the schema. Two implementations of a signature format is how
a security boundary rots.

Its API, which your client code should call:

```python
from pillar_common.bundle import (
    MANIFEST_FILE, SIGNATURE_FILE, PART_KEYS, REQUIRED_PARTS, SCHEMA_VERSION,
    BundleError, ManifestError, SignatureError,
    Manifest, PartInfo,
    load_manifest, dumps_manifest,
    load_public_keys, verify_manifest, verify_signature,
    verify_snapshot_dir, check_acceptance, snapshot_dir_name, sha256_file,
    default_expiry,
)
```

The parts you will call, and their guarantees:

| Function | Guarantee |
|---|---|
| `load_public_keys(str)` | comma-separated pinned base64 keys → key list; raises on a malformed key. This is the rotation mechanism. |
| `verify_manifest(raw, sig, keys)` | checks the signature **before** interpreting a single field, then validates the closed schema. |
| `verify_snapshot_dir(path, keys)` | verifies `manifest.sig` plus every part's size and SHA-256 on disk. Use it after staging. |
| `check_acceptance(m, installed_version=..., now=..., client_version=...)` | returns rejection reasons (empty = accept): rollback, expiry, unknown schema, client too old. **Use this rather than re-deriving the policy**, so hub and client cannot disagree. |

It depends only on `cryptography`, which must be an optional extra in Pillar so
`standalone` mode keeps working with no new dependency.

---

## 2. H4 — client feed source `pillar/intel/hub.py`

Owns: `pillar/intel/hub.py`, `pillar/intel/cache.py`, `pillar/intel/scheduler.py`,
`tests/hub/**` (in the Pillar repo), plus the manifest/verify library if it is
vendored into `pillar/`.

Must not touch: `pillar/cli.py`, `pillar/config.py` (parent owns those).

### 2.1 Shape it must have

The scheduler builds `(name, callable)` jobs and calls each one with no
arguments, catching every exception (`pillar/intel/scheduler.py::_jobs`,
`sync_once`). So `HubClient.sync` must follow the same shape as the other
clients:

```python
class HubClient:
    def __init__(self, cache: IntelCache, http: httpx.Client, *, hub_url: str,
                 public_keys: list[PublicKey], channel: str, state_dir: Path,
                 token: str = "", client_version: str = __version__) -> None: ...

    def sync(self, min_interval: int) -> int:
        """Returns items changed, or -1 on failure. Never raises."""
```

Registered in `IntelScheduler._jobs()` exactly like the others
(`("hub", partial(self.hub.sync, min_interval=...))`), and **only when
`settings.intel_source == "hub"`** — never alongside the standalone feed clients.

### 2.2 Algorithm (spec §5.2)

1. `GET channels/<channel>.json` with `If-None-Match`. `304` → mark synced,
   return `0`.
2. Fetch `manifest.json` and `manifest.sig`; **verify the signature against any
   pinned key before trusting a single field**.
3. `check_acceptance(...)`: reject rollback, expiry, unknown schema, a
   `min_client_version` newer than this client.
4. Download each part into `<state_dir>/hub/staging/v<N>/`, checking size and
   SHA-256 against the manifest. Enforce the same hostile-archive caps
   `YaraifyClient` already uses — `MAX_UNCOMPRESSED_BYTES`, `MAX_RULES`,
   flatten paths, refuse `..`, refuse symlinks and absolute members.
5. **Stage, then swap.** Build the new YARA dir and rules dir completely, then
   switch with a rename. Keep the previous snapshot dir for rollback.
6. Import indicators into `IntelCache` with the **original `source`** preserved
   (spec §3.2 — do not relabel everything `hub`, or the WHM "feed health" page
   and `counts_by_source()` lie). Apply removals. Call `record_feed_file(...)`
   per artifact so `/intel` and the WHM feed-health page keep working.
7. Record `installed_version` and the fetch time, then trigger the reload (H5).

**Failure policy:** any error → keep the last good snapshot, log a redacted
warning, return `-1`. Never block scanning because the hub is down. Never let an
exception escape `sync` — `sync_once` catches them, but a partial write is worse
than a clean failure.

### 2.3 `IntelCache` needs a delete API

The hub's `collector` works around this in `pillar_hub/cache_prune.py`, but the
real fix belongs here: add `delete_older_than(source: str, ts: int) -> int` and
`delete_values(values: list[tuple[str, str, str]]) -> int` to
`pillar/intel/cache.py`. Removals (takedowns, false positives) **must** be able
to propagate to clients; today the cache is append-only.

Add tests that a removal from a new snapshot actually drops the row, and that
`counts_by_source()` reflects it.

### 2.4 Config (parent edits `pillar/config.py`)

```python
PILLAR_INTEL_SOURCE=standalone|hub        # default standalone
PILLAR_HUB_URL=https://hub.example.net/pillar/
PILLAR_HUB_PUBKEYS=<base64>[,<second key>]
PILLAR_HUB_CHANNEL=stable                 # or canary
PILLAR_HUB_TOKEN=                         # optional bearer token (SecretStr)
PILLAR_HUB_INTERVAL_MINUTES=15            # ge=5
PILLAR_HUB_MAX_STALE_HOURS=72             # health warns past this; never blocks scanning
```

In `hub` mode the MalwareBazaar/OTX keys are ignored and the standalone feed
clients are not constructed. `standalone` must behave **exactly** as before —
every existing test unchanged and green (acceptance criterion 6).

### 2.5 systemd

`pillar-intel.service` already runs `pillar intel sync` as `User=pillar` with
network allowed. Keep it. The hub sync writes only under `/var/lib/pillar`, so it
needs **no** new privilege and must never touch the privileged remediation helper.

---

## 3. H5 — hot reload (required; does not exist today)

**Verified in the current code:** `YaraEngine(rules_dir)` is built once at
process start (in `pillar/api/deps.py` and in `pillar watch`), and the WAF rules
directory is resolved by `_waf_rules_dir()` (searches `<repo>/waf/rules` then
`/opt/pillar/waf/rules`). So today **an update only takes effect after a
restart**. The hash lookup already refreshes every 300 s
(`Scanner._refresh_lookup`).

Needed, and this is acceptance criterion 4 ("a rule change reaches a running
client and takes effect **without a restart**"):

- a `reload()` on the scanner / YARA / WAF-rule holders, called after a successful
  swap;
- a setting for the **active** rules directory so a hub bundle can override the
  packaged `builtin.json`;
- for the PHP sensor and the C extension: the extension already supports reload
  (`waf/ext/tests/005_reload.phpt`), so point it at the bundle's `waf-rules.txt`
  via the existing `pillar_waf.rules_path` INI setting.

Test it end to end: publish a snapshot with a new YARA rule and a removed hash,
and assert a running scanner picks up **both** without a restart.

---

## 4. H6 — docs and deploy

Owns `docs/**` and the client-side `deploy/**`:

- `docs/hub.md` (client side: the six settings, what "stale" means, how to
  verify the hub is working),
- `docs/security-model.md` — add the hub trust boundary and link to this repo's
  version,
- install flags,
- `deploy/config/pillar.env.example` with the new `PILLAR_HUB_*` placeholders
  (**empty values only**).

The standing rule applies: every change updates `Pillar/AGENTS.md` in the same
commit (settings table, phase status, gate line with real numbers).

---

## 5. Acceptance criteria (from `PILLAR-HUB-AGENTS.md` §10)

The client work is done when all of these hold, verified by a test:

1. A client with **no** MalwareBazaar/OTX keys and `PILLAR_INTEL_SOURCE=hub`
   detects a seeded known-bad hash after one sync.
2. A tampered, replayed, expired or wrongly-signed bundle is rejected and the
   previous snapshot stays active.
3. Hub unreachable for days: scanning, WAF and quarantine keep working; health
   reports "stale"; nothing crashes.
4. A published rule change reaches a running client and takes effect **without a
   restart**.
5. The QA gate blocks a snapshot whose rules flag anything in the benign corpus
   (this half is already built in the hub repo).
6. `standalone` mode behaves exactly as before.
7. No secret appears in any log on hub or client.

The repo requires the Docker integration suite to cover items 1–3 end to end —
unit tests have historically missed real bugs in this project (`Pillar/AGENTS.md`
§9). The hub repo also has a publishable test hub (builder + static server) you
can run in that integration test.

---

## 6. Suggested order

**H4 → H5 → parent settings → H6 → integration tests → canary → stable.**

H4 and H5 touch different files and can run in parallel; the parent does the
settings and the final gate. Do not start H4 before the `pillar_common/bundle.py`
copy is in place, because both H4 and H5's tests need to build bundled fixtures.

## 7. Validation every agent must run and paste

```powershell
cd D:\project\Pillar
.\.venv\Scripts\python.exe -m pytest -o addopts= --ignore=tests/integration
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m mypy pillar pillar_common
```

Plus the full suite including integration before claiming the phase green, and
the WAF PHP/C suites if you touched `waf/`.

## 8. Where the hub repo is

`D:\project\Pillar-hub` — remote `https://github.com/FosterG4/Pillar-Hub`.

Key files for the client side:

| File | Why you care |
|---|---|
| `pillar_common/bundle.py` | the format and verification library to vendor |
| `docs/CONTRACT.md` | the frozen schema, §1 and §2 |
| `pillar_hub/builder.py` | what the client will actually download |
| `pillar_hub/publisher.py` | the exact web-root layout the client polls |
| `pillar_hub/qa.py` | what a published snapshot has already passed |
| `docs/hub.md` | the deployment/operations guide |
