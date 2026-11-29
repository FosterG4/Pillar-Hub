# Deploying the Pillar hub

The hub is **its own server**. It is not a cPanel host: it has no `/home` mount, no
privileged remediation helper and no application server on the serving path. It
pulls threat intel from the upstream feeds, builds a signed, versioned bundle, and
writes **static files** into a web root that nginx serves.

Clients (every cPanel server) need only:

```
PILLAR_INTEL_SOURCE=hub
PILLAR_HUB_URL=https://hub.example.net/pillar/
PILLAR_HUB_PUBKEYS=<base64 ed25519 public key>
PILLAR_HUB_CHANNEL=stable
```

and **no** abuse.ch or OTX key at all. That is the acceptance criterion the hub
exists to meet.

---

## The one rule that shapes everything

**The signing private key never touches the hub server.**

The hub holds only the *public* key, so a compromised hub (or a compromised CDN)
can serve nothing that a client will accept. Signing happens on a laptop, a hardware
token or a protected CI runner — a different trust boundary from the machine with a
public IP address. `pillar-hub sign` therefore needs no network and no web root, and
it is deliberately **not** automated by any timer here: a pipeline that signs
automatically is a pipeline that can publish a bad bundle at 3 a.m. with no human in
the loop.

---

## Files in this directory

| File | Purpose |
|---|---|
| `pillar-hub-collect.service` | oneshot feed collection, hardened, `User=pillar-hub` |
| `pillar-hub-collect.timer` | the feed collection cadence, `Persistent=true`, every 5 min |
| `pillar-hub-rules.service` | oneshot **rule pack** collection (`collect --only rules`) |
| `pillar-hub-rules.timer` | the rule pack cadence, `Persistent=true`, **daily** (opt-in) |
| `nginx-pillar-hub.conf` | static-only server block; **no-cache** pointers, immutable `snapshots/` |
| `install.sh` | POSIX `sh` installer, safe to re-run |
| `pillar-hub.env.example` | empty placeholders for the two upstream keys only |

### Two collectors, two cadences, on purpose

The hub runs **two separate** collection units and they are not interchangeable:

| | feeds (`pillar-hub-collect`) | rules (`pillar-hub-rules`) |
|---|---|---|
| Command | `collect --once` | `collect --only rules` |
| Cadence | every 5 minutes | daily |
| Writes | the cache DB (`hub.db`) | the rules tree (`rules/`) |
| Changes | continuously — upstream updates these feeds constantly | **only when a human edits `sources.toml`** |

That last row is the reason for the split. Every rule source is pinned to a fixed
40-hex commit SHA, so the collector is deterministic: an unchanged pin produces a
byte-identical tree. A five-minute rule pass would re-download ~8 MB and re-compile
every candidate file to produce the same bytes.

`collect --only rules` is **never** part of the default `collect` pass — running
`pillar-hub collect` does not touch the rules tree.

---

## 1. Install

On a fresh server (AlmaLinux, Rocky, Fedora, Debian or Ubuntu):

```sh
git clone https://github.com/FosterG4/Pillar.git            /opt/pillar-src
git clone https://github.com/FosterG4/Pillar-Hub.git        /opt/pillar-hub-src

sudo sh /opt/pillar-hub-src/deploy/hub/install.sh \
    --src /opt/pillar-hub-src \
    --pillar-src /opt/pillar-src
```

The hub **imports** the real upstream feed clients and detection engines from the
Pillar package; it does not reimplement HTTP or YARA. So `--pillar-src` must point at
a Pillar checkout or wheel that is importable in the hub venv. Pin a released tag —
the live client tree is someone else's working copy.

Preview everything without changing the system with `--dry-run`.

`install.sh` will:

* refuse to run on a cPanel host (the hub must not co-exist with `/home`);
* create the unprivileged `pillar-hub` account;
* create `/var/lib/pillar-hub` (state) and `/var/www/pillar-hub` (web root);
* build `/opt/pillar-hub/venv`, install the Pillar library and the hub package;
* install `/etc/pillar-hub/hub.env` from the example (**never** overwriting an
  existing one) with mode `0640 root:pillar-hub`;
* install the unit and timer;
* install the nginx site and run `nginx -t`;
* start one collection pass, then enable the timer.

It **refuses to finish** when `PILLAR_HUB_PUBLIC_KEYS` is empty, because a hub
without pinned keys can collect and build but can never publish. Override with
`PILLAR_HUB_ALLOW_UNCONFIGURED=1` only when configuration management fills the file
in later.

---

## 2. Configure

```sh
sudo vi /etc/pillar-hub/hub.env
```

The two credentials (both free):

```sh
PILLAR_HUB_MALWAREBAZAAR_AUTH_KEY=...   # https://auth.abuse.ch/
PILLAR_HUB_OTX_API_KEY=...              # https://otx.alienvault.com/
```

The verification key — a **public** key, the same one clients pin:

```sh
PILLAR_HUB_PUBLIC_KEYS=<base64 public key>
```

Generate the keypair on the offline machine, not here:

```sh
pillar-hub keygen --out /media/offline/signing.key
# prints: public key: <base64>
```

Then pin that printed public key in `hub.env` **and** on every client. Rotation works
because both accept a comma-separated *list*: add the new key everywhere, wait for
clients to pick up the release that trusts both, then retire the old one.

Every other setting, with its default, is documented inline in
`pillar-hub.env.example`.

---

## 3. Collect

```sh
sudo -u pillar-hub /opt/pillar-hub/venv/bin/pillar-hub collect --once
```

Prints one item count per feed. A `-1` means that feed failed and the last good data
stays in the cache — one dead upstream never aborts the rest.

The timer then runs this every 5 minutes. Each feed client still honours its own
minimum interval (MalwareBazaar recent ≥ 5 min / full ≥ 24 h, OTX ≥ 60 min,
URLhaus and YARAify ≥ 5 min), so a frequent tick never exceeds the abuse.ch fetch
limits; feeds that are not due simply return `0`. On top of that, one global rate
limiter (`PILLAR_HUB_UPSTREAM_MIN_GAP_SECONDS`, default 2 s) spaces **every**
upstream request, because the hub is now the only puller.

### 3.1 Collect the curated rule pack (separate command)

```sh
sudo -u pillar-hub /opt/pillar-hub/venv/bin/pillar-hub collect --only rules
```

This is a **different collector** from the feed pass above and it is deliberately not
part of it. It fetches each repository declared in
`pillar_hub/collect/rules/sources.toml` at its pinned commit, filters it, compiles
every candidate file on its own, and writes:

```
/var/lib/pillar-hub/rules/INDEX.json                       HC-3 index (tier, licence, sha256, rule_count)
/var/lib/pillar-hub/rules/NOTICE.txt                       attribution notice
/var/lib/pillar-hub/rules/<source_id>/<relative path>.yar  the rules, unmodified
```

That tree is the byte source for `yara-rules.tar.zst`: the builder ships
`yara-rules/INDEX.json`, `yara-rules/NOTICE.txt` and
`yara-rules/<source_id>/...`, so the metadata a client receives always describes the
rules beside it. A file that fails to compile is **rejected and reported**, never
rewritten — that is why `php-malware-finder` currently contributes nothing (its only
kept rule needs a whitelist `include` the layout excludes).

**When to run it:** after editing `sources.toml` (a new pin or a new source), and
otherwise on the daily timer. It is idempotent and deterministic: an unchanged pin
produces a byte-identical tree, and `INDEX.json` keeps its `generated_at` when the
content has not changed.

**Cadence:** `pillar-hub-rules.timer` runs it daily (`OnUnitActiveSec=1d`), *not*
every five minutes. The content cannot change until a human edits a pinned SHA, so a
frequent tick would only re-download and re-compile to the same bytes.
`install.sh` seeds the tree and enables the timer; set
`PILLAR_HUB_INSTALL_RULES_TIMER=0` during install to skip that and drive the collector
yourself. To force a pass after editing the pins:

```sh
sudo systemctl start pillar-hub-rules.service
sudo journalctl -u pillar-hub-rules -n 50
```

Without a rules tree the builder falls back to the legacy flat YARAify directory, and
with `PILLAR_HUB_YARAIFY_ENABLED=false` (the default) that means the bundle carries
**no** external YARA rules at all — the client still compiles its own built-in
PHP/webshell pack, and the WAF rules and ML model still ship. That is a valid bundle,
just a much smaller one. See [`docs/collector-audit.md`](../../docs/collector-audit.md)
for why the upstream pack is off by default.

---

## 4. Build

```sh
sudo -u pillar-hub /opt/pillar-hub/venv/bin/pillar-hub build --channel stable
```

Writes `v000123-20261128T093000Z/` under `/var/lib/pillar-hub/builds` and prints each
part's size. Note the directory it prints; the next steps need it.

---

## 5. QA — the gate that matters

```sh
/opt/pillar-hub/venv/bin/pillar-hub qa --snapshot <built dir>
```

Verifies every part against the manifest, loads the WAF pack, compiles the YARA pack,
and **scans the benign corpus**: if any candidate rule flags a WordPress theme, a
Google Tag Manager snippet or a domain-migration `.htaccess`, the build fails and must
not be signed. It also refuses a snapshot whose item counts collapsed versus the
previous one, which is what catches a truncated upstream download silently emptying
the blocklist.

Exit code `0` means safe to sign. Anything else means fix the data, not the gate.

### 5.1 The first publish after this change needs an explicit reason

Replacing the 2,017-file upstream YARAify pack with the curated pack (~129 files) is
a drop of roughly **94 %** in the `yara-rules` part. The delta check refuses any part
that shrinks more than `PILLAR_HUB_QA_MAX_ITEM_DROP_RATIO` (default `0.25`), so **the
first `qa` after this change will fail** with something like:

```
size_delta: part 'yara-rules' items dropped 94% (2017 -> 129), limit is 25%
```

That is the gate working, not a bug. Supply a specific, true reason:

```sh
# /etc/pillar-hub/hub.env
PILLAR_HUB_QA_ACCEPT_RULE_DROP_REASON=replaced the Windows-PE YARAify pack with curated PHP/WordPress rules from 4 pinned sources
```

What that setting does, and what it does not:

- it exempts **only** the `yara-rules` part — a truncated hash download is still
  refused, even with the reason set;
- it only applies when the part actually breaches the floor;
- the reason is written into the manifest's **signed** `qa` block as
  `accepted_rule_drop_reason`, so every client can see why the count fell;
- it must state the real reason. Putting "n/a" in it defeats the entire point of the
  gate, and the signed block makes that permanent in the published bundle.

It is a one-time operator decision, not a standing permission: once the new baseline
is published, later builds are compared against it and no longer trip the floor.

### 5.2 A snapshot whose rules flag the benign corpus is refused outright

Independently of the drop reason, `qa` refuses any snapshot whose manifest records
`benign_malicious_verdicts != 0`, and it now re-measures all four `qa` counters
(`benign_corpus_files`, `benign_malicious_verdicts`, `rule_count`, `skipped_count`)
against the shipped archive instead of trusting the manifest's claim. A rule that
condemns a benign file must be removed (via `pillar_hub/data/yara-rule-denylist.json`)
or fixed upstream — never waved through.

---

## 6. Sign — on the offline machine

Copy the unsigned snapshot directory to the offline machine, then:

```sh
pillar-hub sign --snapshot <copied dir> --key /media/offline/signing.key
```

It prints the public key so you can confirm it matches the pinned list. Nothing here
needs network access or the web root. This is the only command that reads a private
key.

---

## 7. Publish

Copy the signed directory back to the hub and:

```sh
sudo -u pillar-hub /opt/pillar-hub/venv/bin/pillar-hub publish \
    --snapshot <dir> --channel stable
```

The publisher:

1. re-verifies `manifest.sig` and every part's size and SHA-256 against
   `PILLAR_HUB_PUBLIC_KEYS` — and **refuses** an unsigned, wrongly-signed or tampered
   snapshot. This is the last line of defence before the supply chain;
2. copies the snapshot through a staging directory on the **same filesystem** and
   moves it into place with `os.replace`, so no reader ever sees a partial snapshot;
3. writes `channels/stable.json` **last**, also atomically.

A client therefore sees either the old version or the new one — never a pointer to a
half-written snapshot.

Canary first, when you can:

```sh
pillar-hub publish --snapshot <dir> --channel canary   # 2-3 servers watch this
pillar-hub publish --snapshot <dir> --channel stable   # then everyone
```

The signature covers the manifest, so identical bytes can go to both channels.

---

## 8. nginx

```sh
sudo vi /etc/nginx/conf.d/pillar-hub.conf   # server_name + ssl_certificate
sudo nginx -t && sudo systemctl reload nginx
```

The site config is static-only and deliberately opinionated:

| Path | Cache policy | Why |
|---|---|---|
| `/channels/*.json` | `no-store, no-cache, must-revalidate` | the pointer must take effect immediately, or a rollback and a new publish stall behind a cache |
| `/snapshots/**` | `public, max-age=31536000, immutable` | a snapshot directory is never rewritten, so clients can cache it forever |

`.zst` parts are served as `application/zstd` (RFC 8878) and **decompression is off**:
nginx must pass the signed bytes through unchanged, or every client's SHA-256 check
fails and it (correctly) rejects the bundle.

`autoindex off` plus a `deny` on dotfiles means the staging directory and anything
else outside the bundle layout is not reachable.

**Access control.** The default (Option A) is public static files. If a legal review
says the intel must not be freely redistributable, or you need to revoke a single
server, use Option B — a bearer token or mTLS in front of the same locations. The
commented block in `nginx-pillar-hub.conf` is the starting point. Keep the credential
out of the access log either way.

---

## 9. Operating it

### Prune

```sh
pillar-hub prune --keep 5
```

Never removes a version any channel points at, nor the `previous` of the latest — so
rollback stays possible even with `--keep 1`.

### Roll back

```sh
pillar-hub rollback --channel stable --version 122
```

One command, no rebuild, no re-sign. The snapshot directory is immutable and still on
disk until `prune` removes it.

### Rolling this out to existing clients

The rule pack changed shape: it is no longer a flat tar of `.yar` files but a tree with
`INDEX.json`, `NOTICE.txt` and one directory per source. **Clients must be upgraded before
the hub publishes a structured snapshot**, or they will install the rules but lose the
metadata.

What actually happens to an un-upgraded client, measured rather than assumed (old
`main` extractor run against a real structured v6 pack, 119 rules):

```
old extractor reported written=119
rule files: 119
INDEX.json landed: False
NOTICE.txt landed: False
top-level .yar that YaraEngine would compile: 119
```

So the pre-upgrade client is **not broken** — it keeps detecting, because the old
extractor flattens the tree and its non-recursive glob still finds all 119 files. What it
loses is the tier, licence and attribution in `INDEX.json`. The consequence is that every
rule is then treated as **unknown provenance** (`extended`, report-only), so nothing
auto-quarantines until the client is upgraded. That is the safe direction, but it is a
silent loss of the metadata this release exists to ship.

Order of operations:

1. Ship the **client** release and roll it out. An upgraded client handles both shapes:
   with `INDEX.json` it loads per-source namespaces; without one it falls back to the
   old flat behaviour with no error.
2. Confirm the fleet is upgraded (`pillar intel status` shows a `rule_pack` block with
   `installed: true`).
3. Only then build and publish the first **structured** snapshot from the hub.

Reverse order is recoverable — `pillar-hub rollback --version <previous>` restores a flat
snapshot — but it means a window where clients install rules without their metadata.

**Check which clients pulled a structured snapshot before promoting it** beyond a test
host:

```sh
grep "yara-rules.tar.zst" /var/log/nginx/pillar-hub.access.log* | awk '{print $1}' | sort -u
```

### Status

```sh
pillar-hub status
```

Channel pointers, published versions, per-feed sync state, and whether a signing key
path and public keys are configured.

### When things go wrong

| Symptom | Cause | Fix |
|---|---|---|
| `qa` fails on the benign corpus | a candidate rule is too broad | fix the rule; this is the gate doing its job |
| `qa` fails on item drop | an upstream download was truncated | re-run `collect`, rebuild |
| `publish` refuses | `manifest.sig` missing/wrong key, or no `PILLAR_HUB_PUBLIC_KEYS` | re-sign offline; check the pinned key |
| Clients keep an old version | they reject `version <= installed`, or the manifest expired | build a new version; check `expires_at` vs `PILLAR_HUB_SNAPSHOT_TTL_HOURS` |
| Clients stop updating entirely | TLS expiry, DNS, nginx 5xx | clients keep scanning on the last good snapshot; fix the transport |
| `pillar-hub-collect` exits 226/NAMESPACE | a `ReadWritePaths` entry does not exist | the web root entry has `-` and may be absent; the state dir must exist — re-run `install.sh` |

Clients **never** stop scanning because the hub is down. Fail-open on the request path
is a hard rule in Pillar; the hub is no exception.

### Hardening notes

The unit is hardened like `Pillar/deploy/systemd/pillar-intel.service`, and is
stricter in one respect: `ProtectHome=yes`, because a hub has no legitimate reason to
read any home directory. Two directives carry comments worth reading before changing
them:

* `ReadWritePaths=-/var/www/pillar-hub` — the `-` prefix is load-bearing. Without it a
  missing web root aborts the unit with `226/NAMESPACE` *before* `ExecStart` runs.
  The state dir has no `-` on purpose: a broken install should fail loudly instead of
  silently losing the cache.
* `MemoryDenyWriteExecute` is **not** set: it makes CPython 3.12 fail to create
  threads, which breaks httpx's connection pool entirely. Pillar's own unit documents
  the same finding.

---

## 10. Legal: read this before serving anyone else

The hub **redistributes** abuse.ch data. Before it serves a server you do not own, a
human must confirm in writing, per `PILLAR-HUB-AGENTS.md` §7:

* abuse.ch fair-use and redistribution terms (commercial use of
  MalwareBazaar/URLhaus may require a Spamhaus subscription);
* the "no AI training on abuse.ch data" clause — it applies to the hub too, so the
  seed ML model is built only from the hand-written corpus, never from hub hash data;
* OTX and YARAify terms (YARAify is TLP:WHITE only);
* a privacy statement covering pull-only access, no telemetry, and the nginx access
  log retention period.

Until that is closed: **run the hub only for infrastructure you operate.**
