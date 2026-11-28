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
| `PILLAR-HUB-AGENTS.md` | The original design spec this repo implements. |

## Gate

```powershell
cd D:\project\Pillar-hub
.\.venv\Scripts\python.exe -m pytest -o addopts= tests/hub     # 296 passed
.\.venv\Scripts\python.exe -m ruff check .                     # clean
.\.venv\Scripts\python.exe -m mypy pillar_common pillar_hub     # clean, 12 files
```

**"Done" means pasted command output**, not a claim. `addopts = "-q"` is set in `pyproject.toml`, so pass
`-o addopts=` when you need the summary line.

Current state: **296 tests** (7 test files) across **12 source modules**, ruff and mypy clean.

## The dependency on Pillar is pinned, not live

The hub imports the real feed clients, the YARA engine, the WAF rule pack and the benign corpus from the
`pillar` package. That package is installed from a **pinned copy**, never from a live working tree:

```powershell
pwsh -File deploy/hub/dev-sync-pillar.ps1     # git-archive Pillar@5d6e185 -> .pillar-pinned/
.\.venv\Scripts\python.exe -m pip install -e .\.pillar-pinned
```

Two hard-won reasons, both real incidents:

1. **A live tree breaks the suite.** The hub once tracked `D:\project\Pillar` editable while another agent was
   editing it; a syntax error in `pillar/config.py` failed every hub import mid-run. A test suite that fails
   because someone else is typing is not a test suite.
2. **It must be an EDITABLE install (`-e`).** The hub reads data files that live *beside* the package, not
   inside it — `waf/rules/builtin.json` and `tests/corpus/benign/`. A normal wheel install copies only the
   `pillar/` directory, so those paths vanish and the build dies with
   `no WAF rule source configured and no Pillar builtin.json found`. This happened on the first real server
   deployment. `install.sh` now uses `--editable` and warns when the data dirs are missing.

**Never hardcode `D:\project\Pillar` or any absolute path** in hub code or tests. Resolve data through
`HubSettings` (`resolved_waf_rules_source`, `resolved_qa_benign_corpus_dir`), which uses `pillar_data_root()`.

**Never write under the Pillar repo.** Read it; do not modify it.

## Architecture, in one table

| Module | Job |
|---|---|
| `pillar_common/bundle.py` | Manifest schema (closed), canonical JSON, ed25519 sign/verify with pinned key **lists** for rotation, `verify_snapshot_dir`, and the client's accept/reject policy |
| `pillar_hub/builder.py` | Cache + rules + model → immutable snapshot directory + manifest |
| `pillar_hub/qa.py` | Six-check gate; **nothing is signed or published unless it passes** |
| `pillar_hub/rules_convert.py` | One WAF JSON source → JSON **and** the C extension line format, with `equivalence_report` proving they agree |
| `pillar_hub/collector.py` | Runs the real `pillar.intel.*` clients into a hub-local `IntelCache` |
| `pillar_hub/publisher.py` | Verifies the signature itself, installs atomically, moves the channel pointer **last** |
| `pillar_hub/cache_prune.py` | Hub-local removal API (stopgap until Pillar's `IntelCache` grows one) |
| `pillar_hub/cli.py` | `collect\|build\|qa\|sign\|verify\|publish\|rollback\|prune\|status\|keygen\|version` |
| `pillar_hub/settings.py` | `HubSettings` (env prefix `PILLAR_HUB_`), `pillar_settings()`, `pillar_data_root()` |
| `pillar_hub/logging.py` | Secret-redacting log filter |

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

```sh
git clone https://github.com/FosterG4/Pillar.git     /opt/pillar-src
git clone https://github.com/FosterG4/Pillar-Hub.git /opt/pillar-hub-src
sh /opt/pillar-hub-src/deploy/hub/install.sh --pillar-src /opt/pillar-src
```

Two deployment-only bugs already found this way — both invisible on Windows:

- **`limit_except` is only legal inside a `location`, not at `server` level.** nginx refused to start
  (`"limit_except" directive is not allowed here`). It is scoped to `location /` plus the specific locations.
- **A wheel install of Pillar loses the data dirs** — see "The dependency on Pillar is pinned" above.

The unit sets `WorkingDirectory=/var/lib/pillar-hub`. Run manual commands **from that directory** or as the
unit does; the `pillar` package's settings auto-load `.env` from the CWD, and running from `/` as the service
user fails with `PermissionError: [Errno 13] Permission denied: '.env'`.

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
- **Upstream YARA false positives are not filtered.** The corpus gate *detects* them (see above) but the
  builder has no rule allow/denylist, so a snapshot stays unpublishable until the offending upstream rule is
  excluded. Options under discussion: a builder-side rule denylist with a reason per entry, raising the bar
  for YARA strong evidence, or a two-tier corpus gate (hard-fail on our own rules, warn on upstream ones).
  Changing this touches client verdict semantics, so it needs an owner decision.
- **No deltas.** Every publish is a full snapshot. Add them only after measuring the real hash-list size.
- **`cache_prune.py` reaches into `cache._conn`.** Confined to one helper that raises a clear
  `CachePruneError` if the upstream shape changes. The real fix is a delete API in `pillar/intel/cache.py`
  (client-side H4 work).
- **The hub has not been run against a full production feed load yet.** Collection and build are verified with
  live YARAify data; MalwareBazaar/OTX need real keys in `/etc/pillar-hub/hub.env`.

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
