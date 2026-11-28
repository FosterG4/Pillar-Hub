# CONTRACT.md — the interfaces every hub agent builds against

Status: **frozen**. The parent agent owns this file. If an implementation needs a change here, message the
parent instead of editing it: three agents building against different contracts is how this repo gets
half-finished modules (see `Pillar/AGENTS.md` §4).

Target repo: `https://github.com/FosterG4/Pillar-Hub` (this repo). Source of truth for *what* to build:
`PILLAR-HUB-AGENTS.md` (the design spec, section numbers below refer to it).

**The hub is its own server.** It is not a cPanel server and shares no filesystem with any client. It pulls
from upstream feeds, builds bundles, and writes **static files** into a web root that nginx serves. Nothing
under `pillar/` (the client agent) may be *modified* by this repo — it is imported read-only from the Pillar
checkout.

---

## 0. Layout and ownership

```
pillar_common/bundle.py      H1   manifest schema + ed25519 sign/verify (shared with the client later)
pillar_hub/builder.py        H2   cache + rules + model -> snapshot dir + manifest
pillar_hub/qa.py             H2   gate: refuse to publish a bad snapshot
pillar_hub/rules_convert.py  H2   one WAF rule source -> JSON and C-extension line format
pillar_hub/collector.py      H3   run feed syncs into a hub-local IntelCache
pillar_hub/publisher.py      H3   atomic write to web root, channel pointer last
pillar_hub/cli.py            H3   pillar-hub collect|build|qa|sign|publish|prune
pillar_hub/settings.py       parent  hub settings (env prefix PILLAR_HUB_)
pillar_hub/logging.py        parent  secret-redacting logger
deploy/hub/**                H3   systemd units, nginx site, install script
tests/hub/**                 H1/H2/H3 own their own test files
docs/hub.md                  parent+H6
```

Do not create files outside your scope. Do not edit `pyproject.toml`, `README.md`, `pillar_hub/settings.py`,
`pillar_hub/logging.py`, or `docs/CONTRACT.md` — the parent owns those.

## 0.1 Environment

Python 3.12 venv at `D:\project\Pillar-hub\.venv` with `cryptography`, `zstandard`, `typer`, `httpx`,
`pydantic`, `yara-python`, `pytest`, `ruff`, `mypy`.

**The hub has no dependency on the `pillar` package.** Everything it needs from Pillar is vendored under
`pillar_hub/_vendor/` (provenance table in `pillar_hub/_vendor/README.md`), and the rule pack, benign corpus and
YARA denylist it owns live in `pillar_hub/data/`. The hub server is a plain data server with no agent on it.

**The gate that proves it:** the whole suite must pass with `pillar` **not installed**:

```powershell
.\.venv\Scripts\python.exe -c "import importlib.util; print(importlib.util.find_spec('pillar'))"  # -> None
.\.venv\Scripts\python.exe -m pytest -o addopts= tests/hub
```

Do not add a `pillar` import to hub code, and **never hardcode `D:\project\Pillar`**. Data paths come from
`HubSettings` (`resolved_waf_rules_source`, `resolved_qa_benign_corpus_dir`) or `HUB_DATA_DIR`.

That gives you:

```python
from pillar_hub._vendor.intel.cache import IntelCache, Indicator
from pillar_hub._vendor.intel.malwarebazaar import MalwareBazaarClient
from pillar_hub._vendor.intel.otx import OtxClient
from pillar_hub._vendor.intel.yaraify import YaraifyClient, MAX_UNCOMPRESSED_BYTES, MAX_RULES
from pillar_hub._vendor.intel.urlhaus import UrlhausClient
from pillar_hub._vendor.intel.mb_batches import MalwareBazaarBatchClient
from pillar_hub._vendor.intel.fetch import get_scrubbed, FeedFetchError
from pillar_hub._vendor.waf.rules import RulePack, RulePackError
from pillar_hub._vendor.scanner.yara_engine import YaraEngine
from pillar_hub._vendor.scanner.pipeline import Scanner, Verdict, ScanResult
from pillar_hub._vendor.logging_setup import get_logger
from pillar_hub.settings import HubSettings, HUB_DATA_DIR
```

**Verified API details** (do not re-derive, and do not call these as methods):
`YaraEngine.available`, `YaraEngine.rule_count` and `YaraEngine.skipped_count` are **properties**.
`YaraEngine(<dir with no .yar files>)` falls back to `BUILTIN_RULES` (`rule_count` 1); `YaraEngine()` with no
argument compiles 3 built-in rules. The benign corpus holds **42** files — count at runtime, never hardcode.

## 0.2 Commands every agent must run and paste output for

```powershell
cd D:\project\Pillar-hub
.\.venv\Scripts\python.exe -m pytest -o addopts= --ignore=tests/hub/test_integration_hub.py
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m mypy pillar_common pillar_hub
```

An agent that reports "done" without this output has not finished (`Pillar/AGENTS.md` §4).

---

## 1. Bundle format (spec §3 — frozen)

### 1.1 Version and directory naming

Version is an `int` that starts at `1` and only increases. The snapshot directory name is:

```
v{version:06d}-{created_at:%Y%m%dT%H%M%SZ}      example: v000123-20261128T093000Z
```

`created_at` is timezone-aware UTC. `version` is authoritative; the timestamp in the name is cosmetic and
must not be used for ordering.

### 1.2 Files in a snapshot directory

Required:

| File | Content |
|---|---|
| `manifest.json` | §1.3, canonical JSON (see 1.5), the *only* signed artifact |
| `hashes.sha256.bin.zst` | sorted, deduplicated 32-byte SHA-256 values, zstd-compressed |
| `iocs.jsonl.zst` | one JSON object per line, zstd-compressed |
| `yara-rules.tar.zst` | flat tar of `.yar` files, zstd-compressed |
| `waf-rules.json` | same schema as Pillar's `waf/rules/builtin.json`; the hub ships a copy at `pillar_hub/data/waf-rules.json` |
| `waf-rules.txt` | C-extension line format (§1.6) generated from the JSON |
| `ml-supervised.json` | the seed supervised model, inspectable JSON (`pillar.waf.ml.supervised` format) |

Optional (present only when the builder is given the data):

| File | Content |
|---|---|
| `hashes.sha1.bin.zst` | sorted 20-byte values |
| `hashes.md5.bin.zst` | sorted 16-byte values |

`manifest.sig` is **not** inside the snapshot dir written by the builder — the signer writes it next to
`manifest.json` before publish (§1.4). A snapshot directory without `manifest.sig` is not publishable.

### 1.3 manifest.json

Exactly these fields, no others (unknown fields are rejected on verify so a malicious extra field cannot
smuggle semantics past an old client):

```json
{
  "schema": 1,
  "version": 123,
  "created_at": "2026-11-28T09:30:00Z",
  "expires_at": "2026-12-05T09:30:00Z",
  "channel": "stable",
  "min_client_version": "0.1.0",
  "previous": 122,
  "parts": {
    "hashes.sha256": {"file": "hashes.sha256.bin.zst", "sha256": "<64 hex>", "size": 12345, "items": 900000},
    "iocs":          {"file": "iocs.jsonl.zst",        "sha256": "<64 hex>", "size": 0, "items": 0},
    "yara-rules":    {"file": "yara-rules.tar.zst",    "sha256": "<64 hex>", "size": 0, "items": 0},
    "waf-rules":     {"file": "waf-rules.json",        "sha256": "<64 hex>", "size": 0, "items": 0},
    "waf-rules-c":   {"file": "waf-rules.txt",         "sha256": "<64 hex>", "size": 0, "items": 0},
    "ml-supervised": {"file": "ml-supervised.json",    "sha256": "<64 hex>", "size": 0, "items": 0}
  },
  "sources": {"malwarebazaar": "2026-11-28T09:20:00Z", "urlhaus": "2026-11-28T09:20:00Z"},
  "qa": {
    "benign_corpus_files": 40,
    "benign_malicious_verdicts": 0,
    "builder_version": "0.1.0",
    "rule_count": 0,
    "skipped_count": 0
  }
}
```

Rules:
- `schema` is `1`. A client must reject an unknown schema.
- `previous` is `null` for the first snapshot, otherwise the version this one supersedes.
- `expires_at` is mandatory and must be after `created_at`. Default TTL comes from settings
  (`PILLAR_HUB_SNAPSHOT_TTL_HOURS`, default 168 = 7 days).
- `parts` keys are a **closed set**: `hashes.sha256`, `hashes.sha1`, `hashes.md5`, `iocs`, `yara-rules`,
  `waf-rules`, `waf-rules-c`, `ml-supervised`. `hashes.sha256`, `iocs`, `yara-rules`, `waf-rules`,
  `waf-rules-c`, `ml-supervised` are **required**; the sha1/md5 parts are optional. Every part key present
  must have all four of `file`, `sha256`, `size`, `items`.
- `channel` is one of `stable`, `canary`.
- `sources` maps a feed name to an ISO-8601 UTC timestamp of the data's `last_sync` in the hub cache.
- `qa` records what the QA gate measured.

### 1.4 Signing

`manifest.sig` is the raw 64-byte ed25519 signature over the **exact bytes** of `manifest.json` as published.
Detached, no envelope, no base64, no hash-then-sign: sign the manifest bytes themselves.

Keys:
- Private key: raw 32-byte ed25519 seed. Loaded from a file path in settings
  (`PILLAR_HUB_SIGNING_KEY`), **never** committed, never written by the hub. The design intent is that this
  lives offline and `pillar-hub sign` runs on a different machine, so signer code must not require network
  or the web root.
- Public keys: base64 of the raw 32-byte public key. The manifest does not carry the key; clients pin it.

### 1.5 Canonical JSON

`manifest.json` is serialized as:

```python
json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
```

Deterministic so the builder is reproducible (spec §8: "same input produces byte-identical parts and
identical hashes"). `pillar_common.bundle.dumps_manifest()` is the only function that may serialize a
manifest, and `load_manifest()` the only one that parses it.

### 1.6 WAF rules: JSON is the single source, the `.txt` is generated

`waf-rules.json` keeps the exact schema `pillar.waf.rules.RulePack.load()` accepts — `name`, `version`,
`rules[]` with `id`, `severity`, `action`, `targets`, `pattern`, `flags`, `description`, `tags`. Do not
change a field.

`waf-rules.txt` is generated from it, one rule per line, format read by `waf/ext/pillar_waf.c::pillar_parse_rule_line`:

```
id|severity|sources|pattern
```

- `sources` is a comma list of `param` and/or `ua`, derived from the rule's `targets`:
  `GET`/`POST`/`COOKIE` → `param`; `UA` → `ua`. A rule with no derivable source gets `param`.
- Case-insensitivity must be expressed **inside the pattern** as an inline `(?i)` because the C extension
  compiles with `PCRE2_NEVER_UTF | PCRE2_NEVER_UCP` and no external flags: if the JSON rule has `flags`
  containing `i` and the pattern does not already start with `(?i)`, prepend `(?i)`.
- The pattern is written verbatim to end of line, so a `|` inside a pattern is legal — but a literal
  newline is not; reject (QA) any rule whose pattern contains `\n` or `\r`.
- `#` and blank lines are comments in the C parser; a rule id starting with `#` must be rejected.

## 2. `pillar_common/bundle.py` — H1 (frozen API)

```python
SCHEMA_VERSION = 1
PART_KEYS: frozenset[str]                  # the closed set from §1.3
REQUIRED_PARTS: frozenset[str]

class BundleError(Exception): ...          # base
class ManifestError(BundleError): ...      # schema/validation problems
class SignatureError(BundleError): ...     # verify problems

@dataclass(frozen=True)
class PartInfo:
    file: str
    sha256: str        # 64 lowercase hex
    size: int
    items: int

@dataclass(frozen=True)
class Manifest:
    schema: int
    version: int
    created_at: datetime        # tz-aware UTC
    expires_at: datetime        # tz-aware UTC
    channel: str
    min_client_version: str
    previous: int | None
    parts: dict[str, PartInfo]
    sources: dict[str, str]
    qa: dict[str, object]

def dumps_manifest(m: Manifest) -> bytes: ...                       # canonical, §1.5
def load_manifest(raw: bytes) -> Manifest: ...                      # validates, raises ManifestError
def build_manifest(*, version: int, created_at: datetime, expires_at: datetime, channel: str,
                   min_client_version: str, previous: int | None,
                   parts: dict[str, PartInfo], sources: dict[str, str],
                   qa: dict[str, object]) -> Manifest: ...           # validates then returns

def load_private_key(path: Path) -> SigningKey: ...                 # raises BundleError
def public_key_b64(key: SigningKey) -> str: ...                     # base64 raw 32 bytes
def sign_manifest(m: Manifest, key: SigningKey) -> bytes: ...       # -> 64-byte signature
def load_public_keys(b64: str) -> list[PublicKey]: ...              # comma-separated list
def verify_manifest(raw: bytes, signature: bytes, pubkeys: list[PublicKey]) -> Manifest:
    """Parse+validate the manifest, and require a valid signature from ANY pinned key.

    Raises SignatureError on a bad/truncated signature or wrong key, ManifestError on a bad manifest.
    The signature is checked BEFORE any field is trusted.
    """

def verify_snapshot_dir(path: Path, pubkeys: list[PublicKey]) -> Manifest:
    """Verify manifest.sig and every part's size+sha256 on disk. Raises BundleError."""

def check_acceptance(m: Manifest, *, installed_version: int, now: datetime,
                     client_version: str) -> list[str]:
    """Return rejection reasons (empty = accept): rollback, expired, unknown schema, too-new client req."""
```

`load_private_key` accepts a 32-byte raw seed file (preferred) and a PEM ed25519 private key, so an operator
can use either. Never log key material.

## 3. `pillar_hub/builder.py` — H2 (frozen API)

```python
@dataclass(frozen=True)
class BuildResult:
    version: int
    snapshot_dir: Path
    manifest: Manifest
    part_sizes: dict[str, int]

class Builder:
    def __init__(self, settings: HubSettings, cache: IntelCache) -> None: ...

    def build(self, *, version: int, channel: str = "stable",
              output_root: Path | None = None) -> BuildResult:
        """Write a complete snapshot dir (no manifest.sig) under
        <output_root>/snapshots/v{version:06d}-{ts}Z/. Idempotent per version:
        refuses to overwrite an existing version dir."""
```

Builder responsibilities (spec §4 table + §3):
- hashes from `cache.hash_values("sha256"|"sha1"|"md5")`, **sorted** and deduplicated, packed as raw bytes;
- IOCs from the cache: every `indicators` row whose `itype` is **not** a hash type
  (`sha256`/`sha1`/`md5`), emitted as `{"v","t","s","r"}` per line where `s` is the original source
  (provenance preserved, spec §3.2) and `r` the `source_ref`;
- YARA rules from the YARAify-extracted rules dir in the hub cache, tarred flat (`.yar` only, paths
  flattened to the basename — hostile path handling is the *client's* problem, but do not create a tar with
  `..` or absolute members);
- WAF rules via `rules_convert` from `HUB_DATA_DIR/waf-rules.json` (a vendored copy of Pillar's `waf/rules/builtin.json`) plus any operator override dir;
- the ML model from the supervised model path; if absent, `pillar.waf.ml.supervised.build_seed_model()` and
  serialize with the same format `SupervisedModel.save()` writes (pass an inspectable JSON dump — read
  `save()` and mirror it; do not `pickle`);
- `sources` from `cache.sync_state()`;
- `expires_at = created_at + settings.snapshot_ttl_hours`;
- `previous` = the highest version already present in the output root, or `None`.

Determinism: two builds of the same input cache must produce byte-identical part files. Sort every input,
write no timestamps into part content, and keep tar member order sorted and `mtime=0`.

## 4. `pillar_hub/qa.py` — H2 (frozen API)

```python
@dataclass(frozen=True)
class QaReport:
    ok: bool
    failures: list[str]          # human-readable, each names the check
    checks: dict[str, str]       # check name -> "pass" / "fail: reason"
    benign_corpus_files: int
    benign_malicious_verdicts: int

class QaGate:
    def __init__(self, settings: HubSettings, *, corpus_dir: Path | None = None,
                 previous: BuildResult | None = None) -> None: ...

    def check(self, result: BuildResult) -> QaReport: ...
```

Checks, all mandatory (spec §4.1):
1. every part's size and sha256 match the manifest; JSON parts parse; `waf-rules.json` loads with
   `pillar.waf.rules.RulePack.load`;
2. every WAF rule compiles under Python `re` **and** PCRE2. Use the Python `re` side from `RulePack.load`;
   for PCRE2 do **not** shell out to PHP — the check is "the generated `.txt` line parses and the pattern is
   accepted by PCRE2". Implement the PCRE2 side as a **syntax-subset validation**: reject patterns Python
   accepts but PCRE2 cannot represent in the line format (a literal newline, a leading `#`), and rely on the
   repo's own PHP test suite for real PCRE2 compilation. Document that limitation in the docstring rather
   than faking it.
3. YARA pack compiles via `YaraEngine(snapshot_yara_dir)`; report `rule_count`/`skipped_count`; fail when
   skipped exceeds `settings.qa_max_skipped_rule_ratio` (default 0.10).

   **Correction (verified against the installed Pillar):** `YaraEngine.available`, `.rule_count` and
   `.skipped_count` are **properties**, not methods — use `engine.rule_count`, never `engine.rule_count()`.
   `yara-python` is a dependency of the hub now (it must validate the packs it ships); when it is genuinely
   absent, `YaraEngine.available` is `False` and QA check 3 must **degrade honestly**: report
   `rule_count=0`/`skipped_count=0` and a `checks` entry saying the compiler was unavailable. Never claim a
   compilation happened when it did not.
4. **benign corpus**: scan every file in `HUB_DATA_DIR/benign-corpus/` (vendored copy of Pillar's `tests/corpus/benign/`) with the candidate YARA rules and the
   candidate WAF rules; any `MALICIOUS` verdict fails the build. Use
   `Scanner(cache=IntelCache(<empty temp db>), yara_engine=YaraEngine(<snapshot yara dir>))` so the shipped
   hash list cannot itself condemn a corpus file, and `YaraEngine.scan_data()` where a file trigger matters.
   Record `benign_corpus_files` and `benign_malicious_verdicts` into the manifest `qa` block; a nonzero
   count must fail.
5. size/item sanity vs the previous snapshot: fail when any part's `items` or `size` drops more than
   `settings.qa_max_item_drop_ratio` (default 0.25) versus the previous manifest. Guard against a truncated
   upstream download silently emptying the blocklist.
6. the snapshot version is strictly greater than the last published version.

QA must be runnable against a *built but unsigned* snapshot (that is the point: refuse before signing).

## 5. `pillar_hub/rules_convert.py` — H2 (frozen API)

```python
def load_rule_source(path: Path) -> dict[str, object]:
    """Load and RulePack-validate the JSON source. Raises RulePackError."""

def to_c_lines(pack: RulePack) -> str:
    """Render the C-extension line format (§1.6). Raises ConversionError on a
    pattern that cannot be represented (literal newline, comment-start id)."""

def convert(source: Path, out_json: Path, out_txt: Path) -> tuple[int, int]:
    """Write both artifacts; returns (rule_count, byte sizes... ) -> use (rule_count, lines_written)."""

def equivalence_report(pack: RulePack, lines: str) -> list[str]:
    """Machine check that every rule id in the pack appears exactly once in the
    lines with a pattern that is a literal substring of its JSON pattern
    (allowing the prepended '(?i)'). Returns problems; empty is required by QA."""
```

`equivalence_report` is the mechanical docs-style check (spec §8, `Pillar/AGENTS.md` §8): it proves the two
artifacts describe the same rule set instead of trusting the converter.

## 6. `pillar_hub/collector.py` — H3 (frozen API)

```python
class HubCollector:
    def __init__(self, settings: HubSettings, cache: IntelCache,
                 http: httpx.Client | None = None) -> None: ...

    def sync_once(self) -> dict[str, int]:
        """Run every enabled feed once, each respecting its own min interval.
        Returns {feed: items}; -1 for a feed that failed. Never raises."""

    def run_forever(self) -> None: ...   # loop, settings.collect_interval_seconds
    def stop(self) -> None: ...
```

- Reuse the real clients; do not reimplement HTTP. Construct them exactly as
  `pillar.intel.scheduler.IntelScheduler.__init__` does (read it) — same guards: a missing key disables only
  the feeds that need it.
- Every request whose URL carries a key goes through `get_scrubbed`; the clients already do this. Do not
  add a code path that calls `http.get` on a keyed URL directly.
- Add a conservative global rate limiter shared by all feeds (spec §4.2): a minimum gap between upstream
  requests, default `settings.upstream_min_gap_seconds = 2.0`, enforced in one place. Keep per-feed min
  intervals exactly as the clients already enforce them.
- `PILLAR_MB_BATCHES_*` sample downloads stay hash-only and their payloads are discarded (the existing
  `MalwareBazaarBatchClient` already does this) — enable only when asked.
- Removals must propagate (spec §4.2 **[verify]**): `IntelCache` has **no delete API** today. This agent
  must not modify `pillar/intel/cache.py` (that file belongs to the Pillar client agent, H4). Instead add
  `delete_older_than(source, ts)` / `delete_values(...)` in **`pillar_hub/cache_prune.py`** as a subclass or
  plain functions taking an `IntelCache` and executing SQL against `cache._conn` — and document in a
  docstring that this is a hub-local stopgap until H4 adds the API upstream. If reaching into `_conn` feels
  wrong, expose `prune_older_than(cache, source, cutoff_ts) -> int` and note the follow-up in
  `docs/hub.md`'s TODO section.

## 7. `pillar_hub/publisher.py` — H3 (frozen API)

```python
class Publisher:
    def __init__(self, settings: HubSettings) -> None: ...

    def publish(self, result: BuildResult, *, channel: str | None = None) -> Path:
        """Copy a signed snapshot into the web root and update the channel
        pointer LAST. Returns the public snapshot dir."""

    def rollback(self, channel: str, to_version: int) -> None:
        """Point a channel back at an already-published version. One command."""

    def prune(self, keep: int = 5) -> list[int]:
        """Remove old snapshot dirs, never one referenced by any channel."""
```

Layout under `settings.web_root`:

```
/channels/<channel>.json          {"latest": 123, "manifest": "snapshots/v000123-20261128T093000Z/manifest.json"}
/snapshots/v000123-.../<parts...>
```

- Writing must be atomic: write to a temp dir **on the same filesystem** then `os.replace` the directory,
  and write `channels/<name>.json` last so a client never sees a pointer to a half-written snapshot.
- Refuse to publish a snapshot whose `manifest.sig` is missing or does not verify against the configured
  public key(s) — the publisher is the last line of defence before the supply chain (spec §6).
- `prune` must never delete a version referenced by `channels/*.json` or the `previous` of the latest.
- The web root is served by nginx as static files only: no app server on the hot path (spec §2).

## 8. `pillar_hub/cli.py` — H3 (frozen API)

`typer` app, entry point `pillar-hub`, `no_args_is_help=True`. Commands, from spec §4:

```
pillar-hub collect [--once]        run feed syncs (default: once unless --forever)
pillar-hub build   [--version N] [--channel stable|canary] [--output PATH]
pillar-hub qa      --snapshot PATH [--previous PATH]
pillar-hub sign    --snapshot PATH [--key PATH]
pillar-hub publish --snapshot PATH [--channel stable|canary]
pillar-hub prune   [--keep N]
pillar-hub status                  versions present, channel pointers, last sync per feed
pillar-hub keygen  --out PATH      generate an ed25519 keypair (prints the public key b64)
```

Every command returns a shell exit code: `0` success, `1` failure. A failed QA gate must exit nonzero. Never
print a secret. Register subcommands like `pillar/cli.py` does (`typer.Typer`, `add_typer`) so the style
matches.

`keygen` writes the private key with mode `0600` and prints only the public key; it must refuse to overwrite
an existing key file.

## 9. `pillar_hub/settings.py` and `pillar_hub/logging.py` — parent-owned

```python
class HubSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PILLAR_HUB_", env_file=".env", extra="ignore")

    state_dir: Path = Path("/var/lib/pillar-hub")
    web_root: Path = Path("/var/www/pillar-hub")
    cache_db: Path | None = None            # default state_dir/hub.db
    yara_rules_dir: Path | None = None      # default state_dir/yara-rules
    build_root: Path | None = None          # default state_dir/builds
    channel: str = "stable"
    snapshot_ttl_hours: int = 168           # ge 1
    collect_interval_seconds: int = 300
    upstream_min_gap_seconds: float = 2.0
    malwarebazaar_auth_key: SecretStr = SecretStr("")
    otx_api_key: SecretStr = SecretStr("")
    yaraify_enabled: bool = True
    urlhaus_enabled: bool = True
    mb_batches_enabled: bool = False
    mb_batches_kind: Literal["hourly", "daily"] = "hourly"
    signing_key: Path | None = None
    public_keys: str = ""                   # comma-separated base64, for publisher verify
    min_client_version: str = "0.1.0"
    qa_benign_corpus_dir: Path | None = None    # default: HUB_DATA_DIR/benign-corpus
    qa_max_skipped_rule_ratio: float = 0.10
    qa_max_item_drop_ratio: float = 0.25
    waf_rules_source: Path | None = None    # default: HUB_DATA_DIR/waf-rules.json
    ml_model_source: Path | None = None
    retain_snapshots: int = 5
    log_level: str = "INFO"

    @property resolved_cache_db -> Path
    @property resolved_yara_rules_dir -> Path
    @property resolved_build_root -> Path
    def ensure_dirs() -> None
```

Also, because the hub must reuse the upstream clients, `pillar_hub/settings.py` provides:

```python
def pillar_settings(hub: HubSettings) -> Settings:
    """Map hub settings onto the pillar client Settings the feed clients require
    (keys, state_dir, yara dir, feed toggles). No client-only setting is invented."""
```

`pillar_hub/logging.py`:

```python
def setup_hub_logging(settings: HubSettings, level: int = logging.INFO) -> None
class SecretRedactingFilter(logging.Filter)   # same idea as pillar.logging_setup, hub secrets
```

## 10. Testing (spec §8 — no network in unit tests)

`tests/hub/` must cover, at minimum:

**H1** — signing/verify: good signature, tampered manifest, wrong key, rotated key (second key accepts),
truncated signature; rollback/expiry/schema rejection; canonical serialization is stable; unknown manifest
field rejected; part hash and size mismatch rejected.

**H2** — builder determinism (same cache → byte-identical parts); provenance preserved in IOCs; empty cache
still builds; QA failures: part hash mismatch, bad WAF JSON, hostile archive/pattern, benign-corpus hit,
item-drop ratio, version not increasing. `rules_convert` equivalence report; a rule with a literal newline is
rejected.

**H3** — publisher atomicity (channel pointer written last; no pointer after a failed copy), refuses unsigned
or wrongly-signed snapshots, prune never removes a referenced version, rollback command works; collector
uses `get_scrubbed` (grep-level assertion that no direct keyed `http.get` exists) and never logs a key;
CLI exit codes.

Use `tmp_path` for all state. **No real malware, no real-looking credentials** (`Pillar/AGENTS.md` testing
rules). Integration tests that need Docker must skip cleanly.

## 11. Security rules that are not negotiable (spec §6)

- The signing private key is never written by the hub, never logged, never in the repo, never on the hub
  server. `pillar-hub sign` runs offline or in a protected CI step.
- No secret in any log. Add a test that greps a log after a failing keyed request.
- Hostile archives: caps on members, per-member and total uncompressed size, path flattening, no `..`, no
  absolute paths, no symlinks. The builder must never *create* such an archive either.
- HTTPS + signature both; TLS alone is not authentication of the payload.
