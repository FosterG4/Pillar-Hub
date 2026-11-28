# Vendored Pillar code — provenance and refresh policy

The hub server is a **data server**, not a Pillar client. It must be able to
collect from the upstream feeds and build bundles on a machine that has **no
Pillar deployment installed at all**. To make that true without reimplementing
three thousand lines of carefully-tested detection code, the small, stable parts
of Pillar that the hub needs are vendored here.

Vendored from **Pillar `5d6e185`** (the commit `PILLAR-HUB-AGENTS.md` was written
against), on 2026-11-28.

## What is vendored, and why each piece

| Vendored path | Pillar origin | Why the hub needs it |
|---|---|---|
| `pillar_hub/_vendor/intel/cache.py` | `pillar/intel/cache.py` | The indicator store the collector writes and the builder reads. Verbatim (no internal imports). |
| `pillar_hub/_vendor/intel/fetch.py` | `pillar/intel/fetch.py` | `get_scrubbed`: the abuse.ch key travels in the URL *path*, so a failed request must never log it. |
| `pillar_hub/_vendor/intel/malwarebazaar.py` | same | Upstream feed client |
| `pillar_hub/_vendor/intel/otx.py` | same | Upstream feed client |
| `pillar_hub/_vendor/intel/urlhaus.py` | same | Upstream feed client |
| `pillar_hub/_vendor/intel/yaraify.py` | same | Upstream YARA rule pack (the hub's largest input) |
| `pillar_hub/_vendor/intel/mb_batches.py` | same | Optional upstream hash batches |
| `pillar_hub/_vendor/scanner/yara_engine.py` | same | Compiles the pack the QA gate measures |
| `pillar_hub/_vendor/scanner/pipeline.py` | same | `Scanner`/`Verdict`: the QA gate's benign-corpus verdict logic |
| `pillar_hub/_vendor/scanner/hashes.py` | same | `HashLookup` used by the scanner |
| `pillar_hub/_vendor/scanner/heuristics.py` | same | The heuristics the scanner aggregates |
| `pillar_hub/_vendor/waf/rules.py` | `pillar/waf/rules.py` | `RulePack`: validates the WAF pack the hub ships |
| `pillar_hub/_vendor/waf/supervised.py` | `pillar/waf/ml/supervised.py` | The seed ML model the hub ships |
| `pillar_hub/_vendor/waf/features.py` | `pillar/waf/ml/features.py` | Feature hashing for that model |
| `pillar_hub/_vendor/config.py` | *rewritten from* `pillar/config.py` | Only `redact()`. A 160-line settings class is not worth vendoring for one function. |
| `pillar_hub/_vendor/logging_setup.py` | *rewritten from* `pillar/logging_setup.py` | Only `get_logger()`. The hub has its own redacting setup in `pillar_hub/logging.py`. |

Import statements were rewritten from `pillar.*` to `pillar_hub._vendor.*`; no
other change was made to the vendored modules. Anything that is *hub* behaviour
(a rule denylist, a corpus, a signature format) lives outside this directory.

## What is NOT vendored, deliberately

- **`pillar/config.py` Settings** — the feed clients take plain strings
  (`MalwareBazaarClient(auth_key, cache, http)`), so there is nothing to adapt.
  `HubSettings` carries every knob the hub needs.
- **`pillar/cli.py`, `api/`, `remediation/`, `watcher`** — client-only. The hub
  has no API, no remediation helper and no `/home` access.

## The data files: `pillar_hub/data/`

| File | Origin |
|---|---|
| `waf-rules.json` | a copy of Pillar `waf/rules/builtin.json` |
| `benign-corpus/` | a copy of Pillar `tests/corpus/benign/` (42 files) |
| `yara-rule-denylist.json` | **hub-owned**: upstream rules the corpus proved unsafe |

The WAF rule pack must be copied from Pillar when Pillar's rules change, which is
intentional: the hub decides what it ships, and a rules change is a deliberate
data release rather than something that silently follows another repository's
`main`. The QA gate enforces that decision.

The benign corpus is the gate's own contract. Holding it here means a
reorganisation in the Pillar repository cannot silently change what the hub
refuses to publish.

## Refreshing the vendored code

Only do this deliberately, and re-run the gate afterwards:

```powershell
# 1. copy the files listed above from Pillar at the target commit
# 2. re-apply the import rewrite:
#    from pillar.X       -> from pillar_hub._vendor.<mapped path>
# 3. verify nothing still points at pillar:
.\.venv\Scripts\python.exe -c "import importlib.util; print(importlib.util.find_spec('pillar'))"
#    -> None is the goal; run the whole suite with pillar uninstalled
.\.venv\Scripts\python.exe -m pytest -o addopts= tests/hub
```

The gate that proves the vendoring is honest: **the hub test suite must pass with
the `pillar` package not installed.** If it does not, something still reaches for
the client package.
