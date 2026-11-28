# What the Pillar agents still need to do

**For:** a fresh session working in `D:\project\Pillar`
**From:** the hub side, `D:\project\Pillar-hub` (live at `https://207.148.76.247/`)
**Date:** 2026-11-28 · verified against Pillar `a40c652`

The hub exists and publishes signed bundles. The client side is **mostly done already** — this document says
what is genuinely left, what is verified working, and what must not be broken.

Read `D:\project\Pillar\AGENTS.md` first. Its rules apply and are not optional: one phase at a time, disjoint
file scopes, the parent owns `pillar/cli.py` / `pillar/config.py` / `pyproject.toml` / `README.md`, and
**"done" means pasted command output**.

---

## 0. What is already working (do not redo, do not regress)

I verified each of these against the live hub today, not from a report:

| Piece | State |
|---|---|
| `pillar/intel/hub.py` | ✅ exists (`HubClient`, ~30 KB) |
| `pillar_common/bundle.py` | ✅ vendored, **SHA-256 identical** to the hub's copy |
| `pillar/intel/scheduler.py` | ✅ hub job wired; hub mode is **exclusive** of the standalone feeds |
| `pillar/config.py` | ✅ `intel_source`, `hub_url`, `hub_pubkeys`, `hub_channel`, `hub_token`, `hub_interval_minutes`, `hub_max_stale_hours`, `hub_enabled` |
| `pillar/intel/cache.py` | ✅ delete API: `delete_values`, `delete_older_than`, `delete_source`, `delete_values_for_source` |
| Scanner hot reload | ✅ `Scanner.reload(yara_rules_dir=None)` |
| `pillar watch` | ✅ reloads rules every `RULES_RELOAD_SECONDS` (60 s) |
| `pyproject.toml` | ✅ `hub = ["cryptography>=42", "zstandard>=0.22"]` optional extra |
| `docs/hub.md`, `docs/security-model.md` | ✅ present |
| `PILLAR_HUB_*` in `docs/install.md` + env example | ✅ 6 settings documented |

**End-to-end, proven against the live hub:** a real `HubClient` with `PILLAR_INTEL_SOURCE`-equivalent settings
pulled `https://207.148.76.247/` over the public internet, verified the ed25519 signature, and installed v2
(8 parts, 866 KB of YARA rules), reporting `health: {installed: True, stale: False, version: 2}`.

Also verified refused, in the same integration path: **wrong pinned key** → `sync: -1`, `installed: 0`;
**tampered part** → `sync: -1`, `installed: 0`, message `part waf-rules-c size mismatch`.

---

## 1. THE ONE REAL REMAINING GAP — hot reload in the REST API (H5)

**This is acceptance criterion 4 and it is not met for the API service.**

`pillar/cli.py` reloads rules on a timer. `pillar/api/deps.py` does **not**:

```
pillar/api/deps.py:182     yara = YaraEngine(settings.resolved_yara_rules_dir)   # once, at startup
pillar/api/deps.py:198     rules_dir=_waf_rules_dir(),                          # once, at startup
```

`build_state()` runs when the app starts. There is no reload path, and `pillar/api/*.py` contains **no**
reference to `RULES_RELOAD_SECONDS` or any `reload(` call. So on a server where the WAF scanner is the API
service rather than `pillar watch`:

- a hub publishes a new snapshot → `HubClient.sync` swaps the rules into place and calls its `on_activate`
  hook,
- the API keeps serving the **old** rules until someone restarts `pillar-api.service`,
- which means "a published rule change reaches a running client without a restart" is **false for `/scan`**.

### What to build

Owns: `pillar/api/deps.py`, `pillar/api/app.py`, `tests/test_api.py` (plus a new focused test file if you
prefer). Do **not** touch `pillar/intel/**` (H4 scope) or `pillar/scanner/pipeline.py` (already correct).

1. Give `AppState` a reload method that rebuilds what a new rule pack affects:
   - `state.scanner.reload(settings.resolved_yara_rules_dir)` (the method already exists — use it),
   - rebuild the `Detector` from `_waf_rules_dir()` and `settings.resolved_ml_model_path`, because the WAF
     rule pack is loaded there too,
   - keep the previous objects serving if the rebuild raises: a half-loaded rule set must not take the API
     down. The repo's rule is *fail-open on the request path*.
2. Trigger it the same way `pillar watch` does — a monotonic timer plus `RULES_RELOAD_SECONDS` — not on every
   request, and not by watching the filesystem. Match the existing pattern in `pillar/cli.py` around
   lines 339–350 so the two services behave the same.
3. Make sure the `HubClient.on_activate` callback still forces an immediate reload (it should not have to
   wait up to 60 s for the timer after a successful sync).

### Test that proves it

An integration test, not a unit test — this is exactly the class of bug unit tests miss (`AGENTS.md` §9):

1. start the API with rule set A,
2. `POST /scan` a file that A calls CLEAN,
3. swap in rule set B (add a YARA rule matching that file) **without restarting**,
4. wait past the reload interval,
5. `POST /scan` again and assert it now reports MALICIOUS.

If step 5 still says CLEAN, the gap is not closed.

---

## 2. Missing test coverage — hub integration (H4/H6)

`tests/integration/` has **zero** hub coverage:

```
Get-ChildItem tests/integration -Filter "*hub*"   -> (nothing)
Select-String tests/integration/*.py -Pattern "PILLAR_INTEL_SOURCE|hub" -> 0 matches
```

`PILLAR-HUB-AGENTS.md` §10 wants a real hub + real client container end to end. Write it, and let it **skip
cleanly** when Docker is unavailable, as the repo requires.

Minimum cases (each of these is currently only covered by the hub's own unit tests, in the *other* repo):

| # | Case | Expected |
|---|---|---|
| 1 | client with **no** abuse.ch/OTX key, `PILLAR_INTEL_SOURCE=hub` | detects a seeded known-bad hash after one sync |
| 2 | publish v2 with a **removed** hash and a **new** rule | client picks up both, no restart |
| 3 | publish a **tampered** v3 | client rejects it, keeps v2 |
| 4 | publish a **wrongly-signed** v3 | client rejects it, keeps v2 |
| 5 | hub unreachable for the whole run | scanning, WAF and quarantine keep working; health says `stale`; nothing crashes |
| 6 | `standalone` mode | behaves exactly as before |

You can run a real hub in the test: `pillar-hub build` / `qa` / `sign` / `publish` against a temp web root,
served by a static file server. The hub repo's `docs/hub.md` has the commands; the bundle format is frozen in
its `docs/CONTRACT.md` §1.

---

## 3. Packaging and docs polish (small, do it with the phase)

- `AGENTS.md` mentions the hub only **3 times**. The standing rule in that file says every change updates it.
  It needs: the hub phase in the **Phase status** table, the six `PILLAR_HUB_*` settings in the settings
  table, the new `intel_source` behaviour in the phase description, and the **Gate** line updated with real
  numbers.
- `README.md` should say plainly that a server can run with **no upstream API key at all** when it pulls from
  a hub — that is the whole point of the phase and today the README still reads as if every server needs
  abuse.ch/OTX keys.
- Check `deploy/systemd/pillar-intel.service` still fits: hub sync writes only under `/var/lib/pillar`, needs
  **no** new privilege, and must **never** touch the privileged remediation helper.

---

## 4. Things that will bite you — read before you start

**Hub mode is exclusive.** `scheduler.py` builds the hub client and then skips the standalone feeds entirely:
"The hub already ran these feed clients." Do not make them run together; two pullers on one server is what
the hub exists to prevent, and duplicate rows from different sources would corrupt `counts_by_source()`.

**`pillar_common/bundle.py` is byte-identical to the hub's copy.** If you change it, you change the wire
format — and the hub's copy, and every deployed client. **Message the hub side before touching it.** The
contract lives in `D:\project\Pillar-hub\docs\CONTRACT.md` §1–2.

**Provenance must survive the import.** `IntelCache.source` must keep the original feed name
(`malwarebazaar`, `otx`, …), not be relabelled `hub`, or the WHM "feed health" page and
`counts_by_source()` start lying. The hub ships the original source in each IOC line for exactly this reason.

**Never weaken the safety floor to make a test pass.** The hub's QA gate refuses to publish a snapshot whose
YARA rules flag anything in the benign corpus. On live data it caught three real false positives in upstream
YARAify rules (one matched the literal word *"encrypted"*); those are now denylisted on the hub with the
evidence recorded. If your client tests start flagging benign files, the answer is not a looser check.

**Fail-open on the request path.** Any hub error → keep the last good snapshot, log a redacted warning,
`sync()` returns `-1`, scanning continues. A WAF must never take a site down because a data server is
unreachable.

**No secret in any log.** The abuse.ch key travels in the URL *path*; `httpx` logs full URLs at INFO. The hub
solved this with a logger filter (a level change is not durable — `dictConfig` undoes it) plus
`get_scrubbed` for exceptions. If you add a keyed request anywhere, route it through the same two layers and
add a test that a *failing* keyed request leaves nothing in the log.

**Windows hides permission bugs.** The hub shipped a bug where published files were mode `0600` and nginx
404'd everything; on Windows `chmod` is a no-op and every file reads back `0o666`, so the regression test
passed with the bug reintroduced. If you touch file modes or permissions anywhere, **test on the Linux target
or in Docker**, and make the test `skipif` on Windows with the reason written down rather than passing
vacuously.

---

## 5. Validation — paste the output, or it is not done

```powershell
cd D:\project\Pillar
.\.venv\Scripts\python.exe -m pytest -o addopts= --ignore=tests/integration
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m mypy pillar pillar_common
```

Then, before claiming the phase green:

```powershell
.\.venv\Scripts\python.exe -m pytest -o addopts=        # full suite, incl. integration
```

Plus the WAF suites if you touched `waf/`, and the installer tests if you touched `deploy/`
(`bash deploy/tests/test_deploy.sh`). `addopts = "-q"` is set in `pyproject.toml`, so pass `-o addopts=` when
you need the summary line.

**Acceptance criteria for this phase** (`PILLAR-HUB-AGENTS.md` §10) — the client is done when all hold:

1. A client with no upstream key and `PILLAR_INTEL_SOURCE=hub` detects a seeded known-bad hash after one sync.
2. A tampered, replayed, expired or wrongly-signed bundle is rejected and the previous snapshot stays active.
3. Hub unreachable for days: scanning, WAF and quarantine keep working; health reports stale; nothing crashes.
4. **A published rule change reaches a running client without a restart** ← §1 above is the only thing
   standing between you and this one.
5. The QA gate blocks a snapshot whose rules flag the benign corpus (built and proven on the hub side).
6. `standalone` mode behaves exactly as before; all existing tests unchanged and green.
7. No secret appears in any log on hub or client.

---

## 6. Suggested order

1. **H5 API hot reload** (§1) — the only functional gap, and the one criterion still red.
2. **Hub integration tests** (§2) — locks in criteria 1–3 so they cannot regress.
3. **Packaging and docs** (§3) — `AGENTS.md`, `README.md`, gate line.
4. Run the full gate, then a canary on 2–3 servers before `stable`.

---

## 7. Where the hub is

| | |
|---|---|
| Repo | `https://github.com/FosterG4/Pillar-Hub` |
| Live dev hub | `https://207.148.76.247/` (self-signed cert; AlmaLinux 10.2, SELinux enforcing) |
| Channel pointer | `https://207.148.76.247/channels/stable.json` |
| Bundle contract | `D:\project\Pillar-hub\docs\CONTRACT.md` |
| Security model | `D:\project\Pillar-hub\docs\security-model.md` |
| Current snapshot | v2 — 2,017 YARA rules, 21 WAF rules, seed ML model, `expires_at` 2026-12-05 |

The hub publishes; it does not push. A client polls `channels/stable.json` with `If-None-Match` and pays one
tiny request when nothing changed.
