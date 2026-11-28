# PILLAR-ECOSYSTEM-AGENTS.md — what Pillar and Pillar-Hub are, and how they fit together

Put this file in **both** repos (suggested path: `docs/ECOSYSTEM.md`) and link it from each `AGENTS.md`.
Read it before touching either repo. It is the shared context; each repo's own `AGENTS.md` still holds that repo's rules.

Written against: **Pillar `a40c652`**, **Pillar-Hub `139d89d`** (2026-11-28).
Items marked **[verify]** are things this document could not prove. Check them in code before acting.

---

## 1. What the owner wants, in plain words

There are **two products** and they have **different jobs**. Do not blur them.

| | **Pillar-Hub** | **Pillar** |
|---|---|---|
| Repo | `FosterG4/Pillar-Hub` | `FosterG4/Pillar` |
| What it is | The **data server** for malware / virus / threat data | The **client** installed on every cPanel server |
| Job | Collect threat data from upstream, curate it, test it, sign it, publish it | **Use** that data to scan files, block web attacks (WAF), and act as the antivirus |
| Runs on | One server of its own (not a cPanel host) | Every cPanel/WHM server |
| Talks to | Upstream feeds (abuse.ch, OTX, YARAify) and serves static files | **Only the hub** (after standalone mode is removed) |
| Holds | Feed API keys, the signing key (offline), the data | Pinned hub public key(s), the downloaded data, quarantine, findings |
| Never does | Scan customer files. Run on a cPanel host. Receive anything from clients. | Fetch from abuse.ch/OTX itself. Hold feed API keys. Sign anything. |

One sentence each:
- **Hub = "what is bad".** It owns the malware/virus data: hashes, IOCs, YARA rules, WAF rules, seed ML model.
- **Pillar = "find it and stop it".** It owns scanning, real-time watching, the WAF, ML detection on live traffic,
  quarantine/cleaning, the API and the cPanel/WHM plugins.

The owner's intent: **one server owns all threat data; every cPanel server only pulls it.** A server needs
no abuse.ch/OTX key and makes no upstream calls.

---

## 2. How data flows

```
 upstream feeds                         PILLAR-HUB (one server)                          PILLAR (every cPanel server)
 -------------------                    --------------------------------------           ---------------------------------
 MalwareBazaar  --\                     collect  -> hub cache (SQLite)                    pillar-intel.timer
 URLhaus        ---+--> (hub only) -->  build    -> immutable snapshot dir                 |
 AlienVault OTX ---|                    qa       -> benign-corpus gate (refuses)           v  HubClient (pillar/intel/hub.py)
 YARAify        --/                     sign     -> ed25519, key OFFLINE                   | GET channel pointer (ETag)
 hub-owned rules + seed model ------->  publish  -> static files, pointer written LAST ->  | verify signature -> verify part hashes
                                        nginx serves static files only                     | stage -> atomic swap -> reload
                                                                                           v
                                                                                       scanner / WAF / ML use the new data
```

Direction is **one way**: hub → client. Nothing flows back. **No telemetry**: no customer file, hash, URL or
request is ever sent to the hub or anyone else. Per-site ML baselines stay on the client.

---

## 3. Who owns what (decide where code belongs before writing it)

| Question | Belongs in |
|---|---|
| Fetching from abuse.ch / OTX / YARAify | **Hub** only |
| Feed API keys | **Hub** only (`/etc/pillar-hub/hub.env`) |
| Which upstream YARA rules are too broad (denylist) | **Hub** (`pillar_hub/data/yara-rule-denylist.json`) |
| WAF rule source, benign corpus, seed ML model | **Hub** owns the published data (see 8.4 on the duplicate copy) |
| Deciding if a published snapshot is safe to ship (QA gate) | **Hub** |
| Signing, publishing, rollback, pruning | **Hub** |
| Verifying a snapshot (signature, hashes, rollback, expiry) | **Client**, using the shared `pillar_common/bundle.py` |
| Scanning files, watcher, heuristics, YARA matching | **Client** |
| The verdict on a file (clean / suspicious / malicious) | **Client** (`Scanner`). The hub only predicts it in QA. |
| WAF sensor (PHP) and the C extension | **Client** |
| Quarantine, cleaning, restore, privilege helper | **Client** |
| REST API, cPanel/WHM plugins, hooks | **Client** |
| Packaging (install.sh, RPM, DEB, systemd) | Each repo packages **its own** thing |

Rule of thumb: **if it needs a feed credential or touches upstream, it is the hub. If it touches a customer
file or request, it is the client.** If a change seems to need both, the *data format* is the contract between
them (section 4); change the contract deliberately, not by accident.

---

## 4. The contract between the repos

The full frozen spec is `Pillar-Hub/docs/CONTRACT.md`. The parts every agent must know:

- A **snapshot** is an immutable directory `v{version:06d}-{UTC timestamp}` containing:
  `manifest.json`, `manifest.sig`, `hashes.sha256.bin.zst` (sorted 32-byte values), `iocs.jsonl.zst`,
  `yara-rules.tar.zst`, `waf-rules.json`, `waf-rules.txt` (C extension line format), `ml-supervised.json`
  (+ optional sha1/md5 hash parts).
- The channel pointer is `channels/<stable|canary>.json`, written **last** so no client ever sees a pointer to a
  half-written snapshot.
- `manifest.json` is **closed**: unknown fields, unknown part keys and unknown schema are rejected. `schema` is `1`.
  `expires_at` is mandatory. `version` only increases.
- `manifest.sig` is a detached raw 64-byte ed25519 signature over the **exact bytes** of `manifest.json`.
  The signature is checked **before** any field is trusted.
- Indicators keep their **original** source name (`malwarebazaar`, `otx`, ...) so the client's feed-health
  numbers stay truthful. Never relabel everything `hub`.
- **`pillar_common/bundle.py` exists in both repos and was byte-identical when checked** (`diff` clean). It is the
  one piece of code that must stay identical. Change it in the hub, copy it to the client in the same
  change, and keep a test that compares the two (there is none today; add one, see 7.2).

Failure behaviour that must never change:
1. Hub unreachable, bad signature, tampered part, expired manifest, or rollback → **keep the last good snapshot**, log
   a warning, return `-1`. Scanning, WAF and quarantine **never stop**. Fail-open on updates.
2. **Verified or refused.** Never install unverified data.
3. **No secret in any log** (hub: feed keys; client: hub bearer token).
4. The signing private key never exists on the hub server and is never in a repo.

---

## 5. Current state (verified by running things, 2026-11-28)

### Pillar-Hub `139d89d`
- Gate run in a clean venv with **`pillar` not installed**: ruff clean, mypy clean (32 files),
  **292 passed, 5 failed**. The 5 failures are `tests/hub/test_collector.py` rate-limiter tests. They **pass (27/27)
  when proxy environment variables are unset**: the tests replace `httpx.Client._transport` after construction, and
  httpx mounts an env proxy transport that takes priority. A test that depends on the machine's proxy settings is
  fragile (see 7.2). Not a product bug.
- Has: signed bundle format, builder, six-check QA gate, rules converter, collector, publisher, CLI, deploy
  runbook and nginx config, a 42-file benign corpus, a YARA denylist, and a vendored copy of the Pillar code it needs.
- Runs on a real server (AlmaLinux 10.2) and a live hub exists, according to its docs. **Not run against a full
  production feed load** (MalwareBazaar/OTX keys still need configuring).

### Pillar `a40c652`
- Gate run here: ruff clean, mypy clean (45 files), **948 passed, 6 failed, 2 skipped** (unit only; Docker suite not run).
  The 6 failures are cleaner/remediation tests that **only pass when no `php` binary exists** (50/50 pass with
  `PILLAR_PHP_BINARY=/nonexistent/php`). With PHP present the new `php -l` safety gate rejects the cleaned file and
  falls back to "quarantine instead". So the gate refuses to write broken PHP (good), but those tests were only green
  on a machine without PHP.
- Has: hub client (`pillar/intel/hub.py`, ~700 lines), shared `pillar_common`, cache delete API, scanner hot reload,
  privilege-split remediation helper, benign-corpus test, RPM/DEB that the authors report installed on AlmaLinux 10.3
  and Ubuntu 24.04 (**not re-run here**).
- The README/AGENTS still state **active mode is not production-ready**. Believe that.
- Hub client proven against the live hub by the authors: good snapshot installs; wrong key or tampered part is refused.

### Things earlier reviews found that are now **fixed** (verified by re-running my reproductions on `5d6e185`)
Remediation order (clean before quarantine), CLI wiring, GTM / domain-migration / backup-script false positives,
and the missed `eval($_POST)`, backtick, `create_function`, `.php5`, `.user.ini` and `AddType` cases.

---

## 6. Decisions already made (do not reopen without the owner)

1. **The hub is the only data source for Pillar.** Standalone mode is to be **removed** (details:
   `Pillar-Hub/docs/PILLAR-REMOVE-STANDALONE.md`). No mode switch, no per-server feed keys.
2. **The hub has no dependency on the `pillar` package.** The code it needs is vendored in
   `pillar_hub/_vendor/`. The hub test suite must pass with `pillar` not installed.
3. **`sign` is a separate, offline step.** No flag may make `build` or `publish` sign implicitly.
4. **The QA gate is never weakened to make a build pass.** It already caught real false positives on live data.
5. **The manifest schema stays closed.**
6. **Hub data is a deliberate release**, not something that silently follows the client repo's `main`.

---

## 7. What is left to do, in order

### 7.1 Pillar (client) — owner of `pillar/`, `waf/`, `cpanel/`, `deploy/`
| # | Task | Evidence / where |
|---|---|---|
| C1 | **Remove standalone mode.** Today `pillar/config.py` still has `intel_source` defaulting to `"standalone"`, `malwarebazaar_auth_key`, `otx_api_key`, `hub_enabled`; `pillar/intel/` still contains `malwarebazaar.py`, `otx.py`, `urlhaus.py`, `yaraify.py`, `mb_batches.py`, `fetch.py`; the scheduler still builds them. Follow `PILLAR-REMOVE-STANDALONE.md` including its "prove it is complete" greps and the operator migration note. |
| C2 | **API hot reload.** Hub TODO says `pillar/api/deps.py` builds `YaraEngine` once and never reloads, so a published rule change needs an API restart. `pillar watch` already reloads every 60 s. **[verify]** current behaviour at `deps.py` (~L166–198) first. |
| C3 | **Make the cleaner tests independent of the machine.** Pin `PILLAR_PHP_BINARY` in `conftest.py`, and add both variants: with PHP (expect "refused, fell back to quarantine" for the narrow-span injections) and without PHP. |
| C4 | **Fix the cleaner's root cause**, not just the safety gate: `detect_injections()` returns the span the heuristic matched (for example `eval($_POST`), not the whole statement. Expand to the full statement so cleaning actually succeeds on common injections. |
| C5 | **PHP lint availability on cPanel.** The gate uses `PILLAR_PHP_BINARY` or `shutil.which("php")`. **[verify]** that the service user's `PATH` finds a PHP on a real cPanel host (EasyApache PHP lives under `/opt/cpanel/ea-php*`). If no PHP is found the gate is **skipped** and the old corrupt-write path is back; consider failing closed (quarantine) when no linter is available. |
| C6 | `vendor/` is still in `SKIP_DIRS` (`pillar/scanner/pipeline.py`): attackers hide shells under plugin `vendor/` dirs. **[verify]** whether this was changed after `5d6e185`. |
| C7 | Client-side **hash allowlist** (threat T8: a poisoned hash must not mass-quarantine customer files). Hub docs list it as a gap on both sides. |
| C8 | Keep unit tests free of environment dependence (PHP present or not, proxy env vars, OS). |

### 7.2 Pillar-Hub (data server) — owner of `pillar_hub/`, `pillar_common/`, `deploy/hub/`, hub docs
| # | Task | Evidence / where |
|---|---|---|
| H1 | **Reconcile contradictory docs.** `README.md` still says standalone "stays the default", tells you to `pip install -e /opt/pillar-src`, and calls `pillar/intel/hub.py` "NEW". `docs/CONTRACT.md` §0.1/§9 still describes a pinned `pillar` install, `.pillar-pinned/`, imports from `pillar`, and data defaults under `Pillar/...`. `AGENTS.md` says the opposite (vendored, no dependency). Agents get conflicting orders. Update README and CONTRACT (the parent owns CONTRACT; get the owner's approval). Also `AGENTS.md` links `PILLAR-HUB-AGENTS.md`, which is **not in the repo**: add it or remove the link. |
| H2 | **Vendored-code drift is a correctness risk, not just hygiene.** In my check `heuristics.py`, `pipeline.py`, `yara_engine.py` and `waf/rules.py` in `pillar_hub/_vendor/` **differ** from current Pillar (`cache.py` matches). The QA gate decides "would this snapshot quarantine benign files?" with the **vendored** scanner, but clients run the **current** one. The gate can pass data the real client would condemn, or the reverse. Fix: record the Pillar commit each vendored file came from, add a CI check that fails when drift exceeds policy, and store `client_logic_commit` in the manifest `qa` block (extend the closed schema deliberately, with a schema bump or an agreed field). |
| H3 | **Add the missing contract test:** `pillar_common/bundle.py` must be byte-identical between the two repos (compare against a pinned Pillar ref in CI). |
| H4 | **Fix fragile tests:** inject the mock transport through the client constructor and set `trust_env=False`; no unit test may depend on proxy env vars. |
| H5 | **Docs disagree about the hash allowlist.** README's threat table lists "hash allowlist on the client, safe-hash list in the builder" as a control; AGENTS `Known gaps` says neither exists. Make the docs say what is true; build it (C7 + a builder-side safe list). |
| H6 | Real feed load: configure MalwareBazaar/OTX keys, run a full `collect → build → qa → sign → publish` and record real part sizes. Decide on **deltas** only after that measurement. |
| H7 | The YARA denylist is manual and will keep growing. Implement one of the options already named in `AGENTS.md` (higher bar for YARA-only verdicts, or a two-tier corpus gate: hard-fail on hub rules, warn on upstream ones) once the owner picks. |

### 7.3 Human-only items (agents must not "close" these)
1. **Legal.** The README says abuse.ch data is fair-use and commercial use of MalwareBazaar/URLhaus/ThreatFox may
   need a Spamhaus subscription. A hub that redistributes this data to servers the owner does not run may count as
   redistribution. The hub docs say it must serve only the owner's own infrastructure until a human closes the checklist.
   **The live hub is reachable over the public internet according to the hub's own docs; confirm the access
   control (token / allowlist) matches that promise.** No AI training on abuse.ch data.
2. **Signing key custody** (offline machine, hardware token, or protected CI secret) and the **key-rotation drill**.
3. **TLS identity.** The live hub is addressed by IP with a short-lived Let's Encrypt IP certificate. A hostname
   is easier to rotate and pin; decide.
4. **Canary channel policy:** which servers, how long, who promotes to stable.

---

## 8. Open questions for the owner
1. Is every client server the owner's, or will third parties pull from the hub? (decides access control and legal)
2. **Single source of truth for rules (needs a decision).** The hub's `waf-rules.json` and the client's
   `waf/rules/builtin.json` are two copies (21 rules each, identical IDs today). Recommended: the hub owns the data;
   the client's `builtin.json` is only a bootstrap fallback until the first sync, kept equal by a test. Confirm.
3. Should the client's bundled seed ML model and the hub's published one be the same file, built once?
4. Should findings ever flow back to the hub? Default **no**. If yes it needs its own explicit opt-in design.

---

## 9. Working rules for every agent (both repos)

- Follow each repo's `AGENTS.md`: one phase at a time, **disjoint file scopes**, never two agents on one file,
  the parent owns the integration files (`cli.py`, `config.py`/`settings.py`, `pyproject.toml`, `README.md`,
  `docs/CONTRACT.md`), and **"done" means pasted command output**, not a claim.
- **State the scope in the prompt**, including what the agent must NOT touch. Paste real signatures; do not make agents guess.
- **Do not write into the other repo.** A change that needs both repos is two changes plus a contract note.
- Every change updates that repo's `AGENTS.md` in the same commit (the hub's standing rule; adopt it in Pillar too).
- **Test the real thing:** end-to-end tests with real files, not only fakes. Tests must pass **with and without PHP**,
  **with and without proxy env vars**, and on Linux.
- No real malware and no real-looking credentials in the repo or tests (use `test-token-not-a-real-credential-0000`).
- Never hardcode a developer path (`D:\project\...`). Resolve paths through settings.
- No scratch/probe scripts left in the tree. Hard iteration caps on runaway agents.
- Mutation-test security tests: break the code on purpose and confirm the test fails.

### Validation to paste (Linux form; the repos' own docs show the Windows form)
```
# Pillar
python -m pytest -o addopts= --ignore=tests/integration
python -m ruff check .
python -m mypy pillar pillar_common
php waf/php-sensor/test-sensor.php          # when waf/ is touched
perl cpanel/hooks/tests/test_pillar_hooks.pl   # when cpanel/ is touched

# Pillar-Hub (must pass with the `pillar` package NOT installed)
python -c "import importlib.util; print(importlib.util.find_spec('pillar'))"   # expect None
python -m pytest -o addopts= tests/hub
python -m ruff check .
python -m mypy pillar_common pillar_hub
```

---

## 10. Glossary
- **Snapshot / bundle**: one complete, signed, versioned set of detection data the hub publishes.
- **Channel**: a named pointer to a snapshot (`stable`, `canary`).
- **Manifest**: the signed list of parts with their sizes and hashes.
- **QA gate**: hub check that refuses to publish data that would flag harmless files (benign corpus) or is malformed.
- **Benign corpus**: a set of harmless real-world files (GTM pages, WordPress files, backup scripts) that must never be flagged.
- **Fail-open**: if something breaks (hub down, bad update), protection keeps running on the last good data.
- **Active mode**: Pillar quarantines/cleans automatically. **Detect-only**: it only reports. Detect-only is the safe default.
