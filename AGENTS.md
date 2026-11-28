# AGENTS.md — working on Pillar Hub

Guidance for AI agents and humans contributing to this repository.

## What this is

The **central hub** for the [Pillar](https://github.com/FosterG4/Pillar) antimalware platform.

One server pulls the upstream threat feeds, builds the detection data (hashes, IOCs, YARA rules, WAF rules,
seed ML model) into a signed, versioned snapshot, and publishes it as **static files**. Every cPanel server
then downloads that snapshot instead of talking to abuse.ch / OTX itself.

**The hub is its own server.** It is not a cPanel host, it shares no filesystem with any client, and it serves
static files only — no application server on the hot path.

Read first:

| Document | What it covers |
|---|---|
| [`docs/CONTRACT.md`](docs/CONTRACT.md) | The **frozen** bundle/manifest format and every module's public API. Read before changing a signature. |
| [`docs/hub.md`](docs/hub.md) | Deploying and operating the hub. |
| [`docs/security-model.md`](docs/security-model.md) | Threat model, controls, and the legal checklist a human must close. |
| [`docs/HANDOFF-to-Pillar.md`](docs/HANDOFF-to-Pillar.md) | The client-side work (H4/H5/H6), which belongs in the **Pillar** repo. |
| [`docs/ECOSYSTEM.md`](docs/ECOSYSTEM.md) | **What the hub and the client each are**, who owns what, and the contract between them. Read this before deciding where code belongs. |

## Gate

```powershell
cd D:\project\Pillar-hub
.\.venv\Scripts\python.exe -m pytest -o addopts= tests/hub     # 438 passed, 1 skipped
.\.venv\Scripts\python.exe -m ruff check .                     # clean
.\.venv\Scripts\python.exe -m mypy pillar_common pillar_hub     # clean, 40 files
```

**"Done" means pasted command output**, not a claim. `addopts = "-q"` is set in `pyproject.toml`, so pass
`-o addopts=` when you need the summary line.

Current state: **438 tests** (11 test files, 1 skipped on Windows) across **12 hub modules** plus the
`pillar_hub/collect/` rule collector and the **19-module vendored layer**, ruff clean, mypy clean over 40
checked files.

## The dependency on Pillar: there is none, by design

**The hub is the data server. The Pillar client is the consumer.** Clients pull a signed snapshot and
**never hold an abuse.ch / OTX / YARAify key**. The hub owns all collection, so it is the only thing that
talks to the upstream feeds.

That boundary is why the client package must **not** be deployed here. The parts of Pillar the hub needs are
**vendored** in `pillar_hub/_vendor/` — see [`pillar_hub/_vendor/README.md`](pillar_hub/_vendor/README.md)
for the file-by-file provenance and the refresh policy. The hub has **no dependency on `pillar`**, and it
must not grow one.

**The gate that proves it:** the whole suite must pass with the `pillar` package *not installed*:

```powershell
.\.venv\Scripts\python.exe -c "import importlib.util; print(importlib.util.find_spec('pillar'))"   # -> None
.\.venv\Scripts\python.exe -m pytest -o addopts= tests/hub                                          # -> 438 passed, 1 skipped
```

Three real failures led here, each invisible on Windows:

1. **A live working tree breaks the suite.** The hub once installed Pillar editable from
   `D:\project\Pillar` while another agent was editing it; a syntax error in `pillar/config.py` failed every
   hub import mid-run. A test suite that fails because someone else is typing is not a test suite.
2. **A wheel install loses the data files.** The hub read `waf/rules/builtin.json` and
   `tests/corpus/benign/` from *beside* the installed package. A normal install copies only `pillar/`, so the
   build died with `no WAF rule source configured and no Pillar builtin.json found`. This happened on the
   first real server deployment.
3. **Installing Pillar on the hub is simply wrong.** The hub is a data server; the owner's rule is that the
   Pillar client is not deployed on it. Vendoring removes the argument entirely.

Rule packs, the benign corpus and the denylist live in `pillar_hub/data/` and are **hub-owned data**. A rule
change is a deliberate data release, not something that silently follows another repository's `main`.

**Never hardcode `D:\project\Pillar` or any absolute path** in hub code or tests. Resolve data through
`HubSettings` (`resolved_waf_rules_source`, `resolved_qa_benign_corpus_dir`) or `HUB_DATA_DIR`.

## Architecture, in one table

| Module | Job |
|---|---|
| `pillar_common/bundle.py` | Manifest schema (closed), canonical JSON, ed25519 sign/verify with pinned key **lists** for rotation, `verify_snapshot_dir`, and the client's accept/reject policy |
| `pillar_hub/builder.py` | Cache + rules + model → immutable snapshot directory + manifest; applies the YARA denylist |
| `pillar_hub/qa.py` | Six-check gate; **nothing is signed or published unless it passes** |
| `pillar_hub/rules_convert.py` | One WAF JSON source → JSON **and** the C extension line format, with `equivalence_report` proving they agree |
| `pillar_hub/collector.py` | Runs the **vendored** feed clients into a hub-local `IntelCache` |
| `pillar_hub/collect/rules/` | Pinned public YARA sources -> the structured HC-2 rules tree the builder ships |
| `pillar_hub/publisher.py` | Verifies the signature itself, installs atomically, moves the channel pointer **last** |
| `pillar_hub/cache_prune.py` | Hub-local removal API (stopgap until the cache grows a delete API upstream) |
| `pillar_hub/cli.py` | `collect\|build\|qa\|sign\|verify\|publish\|rollback\|prune\|status\|keygen\|version` |
| `pillar_hub/settings.py` | `HubSettings` (env prefix `PILLAR_HUB_`), `HUB_DATA_DIR`, `feed_credentials()` |
| `pillar_hub/logging.py` | Secret-redacting log filter |
| `pillar_hub/data/` | **Hub-owned data**: WAF rule source, benign corpus, YARA rule denylist |
| `pillar_hub/_vendor/` | Vendored Pillar collection + detection code. **No `pillar` import may cross into hub code.** |

### The lifecycle is split across trust domains — do not collapse it

```
collect  (networked)  ->  build  ->  qa  ->  sign (OFFLINE)  ->  publish  ->  prune/rollback
```

`sign` is separate because the **private key is the whole supply chain**: a bad bundle reaches every server.
It must never exist on the hub server. Do not add a flag that makes `build` or `publish` sign implicitly.

## Security invariants (not negotiable)

1. **The signing private key is never written by the hub, never logged, never in this repo, never on the hub
   server.** The only writer is `pillar-hub keygen` → `save_private_key()`, which refuses to overwrite.
2. **No secret in any log.** The abuse.ch key travels in the URL *path*, and `httpx` logs full request URLs at
   INFO. `get_scrubbed` scrubs exceptions; a logger **filter** (`_DropRequestUrlLogs`) covers the URL line
   because raising the level is not durable (`dictConfig` undoes it). Keep both layers.
3. **The manifest schema is closed.** Unknown fields, unknown part keys and unknown schemas are rejected, so a
   future hub cannot smuggle semantics past an older client, and an older client cannot half-understand a
   newer bundle.
4. **Part `file` must be a bare filename** — no `/`, no `\`, no `..`.
5. **The signature is checked before any field is trusted.** `verify_manifest` verifies bytes, then parses.
6. **Publish refuses an unverifiable snapshot.** No pinned public keys → refuse. Bad signature → refuse. A
   refused publish must not move the channel pointer.
7. **Hostile archives:** caps on members, per-member and total uncompressed size, path flattening, no symlinks,
   no absolute paths, no `..`. The builder must never *create* such a member either.
8. **HTTPS + signature.** TLS alone is not authentication of the payload — a compromised CDN terminates TLS.

## Testing rules

- No network in unit tests. `tmp_path` for all state.
- **No real malware, and no real-looking credentials.** Use
  `test-token-not-a-real-credential-0000`; a synthetic Stripe-shaped string once tripped GitHub push
  protection in the Pillar repo.
- Do not leave scratch/probe scripts in the tree. Put throwaways in `$env:TEMP`.
  (An agent in the Pillar repo once wrote 72 probe scripts and zero C code.)
- Integration tests that need Docker or a live server must **skip cleanly**, never fail.
- Mutation-test your security tests. One "no key in the log" test was **vacuous** because
  `setup_hub_logging` calls `root.handlers.clear()`, silently removing the capture handler — it was asserting
  against an empty list. Deliberately break the code and confirm the test fails.

## Deploying to a real server

Verified on **AlmaLinux 10.2** (SELinux enforcing, firewalld active, Python 3.12, nginx 1.26).

The hub is **self-contained**: no Pillar checkout, no Pillar package.

```sh
git clone https://github.com/FosterG4/Pillar-Hub.git /opt/pillar-hub-src
sh /opt/pillar-hub-src/deploy/hub/install.sh
```

The installer refuses to finish without `PILLAR_HUB_PUBLIC_KEYS` (a hub that cannot publish is not a hub),
and it verifies after installing that `import pillar_hub.cli` works **with no `pillar` package present** —
that is the check that keeps the vendoring honest.

Three deployment-only bugs found this way — all invisible on Windows:

- **`limit_except` is only legal inside a `location`, not at `server` level.** nginx refused to start
  (`"limit_except" directive is not allowed here`). It is scoped to `location /` plus the specific locations.
- **A wheel install of Pillar lost the data dirs** the hub read from beside the package.
- **Installing Pillar on the hub was wrong in the first place** — the hub is the data server. Vendored code
  removed the dependency; the installer now warns that `--pillar-src` is ignored.

Manual commands should run as the unit does (`cd /var/lib/pillar-hub` first). The settings autoload `.env`
from the CWD, so running from `/` as the service user fails with a permission error.

**On SELinux-enforcing hosts the web root needs a label, or nginx answers 404 even with correct Unix
permissions.** Files created under `/var/www` get `var_t`, and the nginx worker is denied:

```sh
semanage fcontext -a -t httpd_sys_content_t "/var/www/pillar-hub(/.*)?"
restorecon -R -v /var/www/pillar-hub
```

The publisher sets `0644`/`0755` on published files explicitly. Do not "fix" a 404 by loosening the state
directory instead: the state dir is private and the web root is public, and they have different needs.

### The QA gate is the last line before signing — and it works

On live data the gate refused a snapshot that would have quarantined customer files:

```
benign_corpus: fail: 3 of 42 benign corpus files reached a MALICIOUS verdict
  analytics-gtm-newsletter-page.html -> YARA MULTI_Malware_RemcosRAT_ForgeAuto_4785f0c3
  analytics-gtm-noscript-page.html   -> YARA MULTI_Malware_RemcosRAT_ForgeAuto_4785f0c3
  page-embedded-maps.html            -> YARA DetectEncryptedVariants; YARA RANSOMWARE
QA gate FAILED — snapshot must not be published
```

Broad public YARAify rules match Google Tag Manager snippets and an embedded-maps page. A YARA match is
**strong evidence on its own**, so publishing that snapshot would have quarantined benign files on every
client. It passed on an empty cache and failed on real data — which is exactly why the gate exists and why
it must never be weakened to make a build go green.

### Certificates

Let's Encrypt issues **IP address certificates** (generally available since 2026-01-15). They **must** use the
`shortlived` profile (~6 days) and only `http-01`/`tls-alpn-01` challenges. Certbot ≥5.4 is needed for
`webroot` + `--ip-address`; there is no web-server installer support yet, so a `--deploy-hook` must reload
nginx from `live/<IP>/fullchain.pem`. `install.sh` deliberately does not manage certificates.

### Two collectors, two timers — do not merge them

| Unit | Command | Cadence | Why |
|---|---|---|---|
| `pillar-hub-collect.{service,timer}` | `collect --once` | 5 min | the feeds change continuously; each client still honours its own min-interval |
| `pillar-hub-rules.{service,timer}` | `collect --only rules` | daily | **every rule source is pinned to a commit SHA**, so the content cannot change until a human edits `sources.toml`; a frequent tick would re-download ~8 MB to produce byte-identical output |

`collect --only rules` is **never** part of the default `collect` pass. The rule tree it writes
(`<STATE_DIR>/rules/{INDEX.json,NOTICE.txt,<source_id>/…}`) is the byte source for `yara-rules.tar.zst`.
`install.sh` seeds that tree and enables the daily timer; `PILLAR_HUB_INSTALL_RULES_TIMER=0` skips it.

**Snapshot artifacts carry a content-type contract:** the tar's `INDEX.json` must describe exactly the rule
files beside it. The denylist runs at build time, *after* the collector wrote the index, so the builder prunes
denied entries out of the shipped index — a stale entry would make the client reject the whole pack, because
it verifies every index path and digest.

## The standing rule: every change updates this file

**Any change to code, packaging, tests or docs updates `AGENTS.md` in the same commit.** Specifically:

| If you changed… | Update |
|---|---|
| test counts, file counts, gate numbers | the **Gate** line |
| a setting | `deploy/hub/pillar-hub.env.example` and `docs/hub.md` |
| a CLI command | `docs/hub.md` and the CLI table here |
| a public signature | `docs/CONTRACT.md` (frozen — message the owner first) |
| a manifest/bundle field | `docs/CONTRACT.md` **and** `docs/HANDOFF-to-Pillar.md` |
| deploy units, nginx, installer behaviour | the **Deploying to a real server** section |
| a gap you could not close | **Known gaps**, with a reproduction |

Numbers in the Gate line are what a fresh run prints — never hand-waved, never copied from an older run.

## Known gaps

Recorded, not hidden. Also in [`docs/security-model.md`](docs/security-model.md) §6.

- **No hash allowlist (threat T8).** The builder applies no safe-hash list and the client has no hash
  allowlist. A poisoned hash entry is a mass-quarantine risk mitigated only by trusting the upstream feeds.
- **The QA PCRE2 check is a representability check, not a real PCRE2 compile.** `qa.py` rejects patterns the C
  extension's line format cannot carry and Python-`re`-validates the rest, but it does not execute PHP. Real
  PCRE2 coverage stays in the Pillar repo's `phpt` suite. This is stated in the module docstring and asserted
  by a test — do not quietly upgrade the claim.
- **Upstream YARA false positives are mitigated, not solved.** The corpus gate *detects* them and
  `pillar_hub/data/yara-rule-denylist.json` *excludes* the offending upstream rules, each with the evidence that
  condemned it (rule name, condition shape, measured hit count, named corpus files). That denylist is maintained
  by hand: a newly-broad upstream rule will keep a snapshot unpublishable until someone reviews it and either
  denies it or fixes the gate. Report bad rules upstream. **Ten `pressidium` entries were added on 2026-11-29**
  — four rule definitions plus the six files that `include` them, because YARA `include` copies the included
  rules into the including file's compilation unit. Removing only the definitions leaves the same detections
  firing under the wrappers' namespaces.
  The remaining options if this becomes a treadmill: raise the bar for YARA strong evidence (changes client
  verdict semantics) or a two-tier corpus gate (hard-fail on hub rules, warn on upstream ones).
- **`php-malware-finder` ships no rules.** Its only file matching `data/*.yar` is `data/php.yar`, which needs
  `include "whitelist.yar"`; the whitelists are excluded because they are include dependencies, not standalone
  rules (H0 C6). It is rejected with the compiler's own error. The repository is also archived upstream.
- **The vendored layer must be refreshed deliberately.** Pillar is being reworked, so the vendored copies in
  `pillar_hub/_vendor/` will drift (see its README). The hub still builds the *same bundle format*, which is
  the contract that matters; but a security fix in an upstream client must be re-applied here by hand.
- **No deltas.** Every publish is a full snapshot. Add them only after measuring the real hash-list size.
- **The hash allowlist gap is stated inconsistently.** `README.md`'s threat table lists "hash allowlist on the
  client, safe-hash list in the builder" as though it exists; it does not, on either side. Build it or remove
  the claim — a security control that is documented but absent is worse than one that is acknowledged missing.
- **Vendored drift has no automated check.** `tests/hub/test_contract.py` proves `pillar_common/bundle.py` is
  byte-identical to the client's copy, but nothing checks the vendored modules under `pillar_hub/_vendor/`.
  Note how the drift was actually measured: comparing **raw bytes** reports four false positives, because the
  vendored copies rewrite `pillar.*` imports to `pillar_hub._vendor.*`. Normalise the rewrite before diffing.
  `cache.py` has no rewrite, which is why it "matched" and the others looked drifted. A real drift check
  belongs in CI with the source commit recorded per file.
- **`PILLAR-HUB-AGENTS.md` is not in this repo**, though `docs/CONTRACT.md` and others reference it as the
  design spec. It lives outside the repo; `docs/ECOSYSTEM.md` is the in-repo replacement for the shared
  context.
- **`cache_prune.py` reaches into `cache._conn`.** Confined to one helper that raises a clear
  `CachePruneError` if the vendored cache changes shape.
- **The hub has not been run against a full production feed load yet.** Collection and build are verified with
  live YARAify data (2,020 rule files); MalwareBazaar/OTX need real keys in `/etc/pillar-hub/hub.env`.

## Working with multiple agents

The Pillar repo was built phase by phase with parallel agents and the same rules apply here:

1. **One phase at a time.** Do not start the next until the current one is integrated and the gate is green.
2. **Disjoint file scopes.** State what each agent must **not** touch. The parent owns
   `docs/CONTRACT.md`, `pyproject.toml`, `README.md`, `AGENTS.md`, `pillar_hub/settings.py`,
   `pillar_hub/logging.py` and `pillar_hub/cli.py`.
3. **Paste the real interfaces into the prompt.** Agents cannot guess an API, and `YaraEngine.available`,
   `.rule_count` and `.skipped_count` are **properties**, not methods.
4. **Demand validation, not claims.** Every prompt ends with the exact commands and their output.
5. **Constrain runaway agents.** Hard iteration caps — "max 10 iterations on one check", "write code first".
6. **Verify agent output yourself.** Agents get interrupted and leave truncated reports. List the files and
   run the gate.
7. **Never let two agents edit one file**, and never let an agent own a shared resource you need to test.
8. **Ask agents to verify claims mechanically.** A script that compares code to prose finds what tests miss.
