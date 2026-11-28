# Pillar Hub — deployment guide

How to run the central hub on **its own server**, and how a cPanel server pulls
from it.

The hub is not a cPanel host. It has no access to any web root, no privileged
remediation helper and no `/home` mount. It pulls threat intel, builds a signed
bundle and writes static files that nginx serves.

---

## 1. What you need

| Requirement | Notes |
|---|---|
| One server, ideally not customer-facing | AlmaLinux, Rocky, Debian, Ubuntu all work |
| Python 3.11+ | 3.12 is what CI uses |
| nginx (or any static file server / CDN) | static files only; no app server on the hot path |
| Upstream credentials | abuse.ch auth key, OTX API key (YARAify and URLhaus need no key of their own) |
| An **offline** signing machine | laptop, hardware token or protected CI runner |

The signing key must not live on the hub server. That separation is the point:
if the hub is compromised, the attacker can serve *nothing* that a client will
accept.

---

## 2. Install

```sh
# the hub imports the real feed clients and detection engines from Pillar
git clone https://github.com/FosterG4/Pillar.git /opt/pillar-src
git clone https://github.com/FosterG4/Pillar-Hub.git /opt/pillar-hub-src

python3 -m venv /opt/pillar-hub/venv
/opt/pillar-hub/venv/bin/pip install -e /opt/pillar-src
/opt/pillar-hub/venv/bin/pip install -e /opt/pillar-hub-src
```

`deploy/hub/install.sh` automates this on a fresh server; run it with `--help`
to see the flags. It creates the `pillar-hub` service account, the state
directory, the env file and the nginx site.

---

## 3. Configure

Copy `deploy/hub/pillar-hub.env.example` to `/etc/pillar-hub/hub.env`, then:

```sh
PILLAR_HUB_MALWAREBAZAAR_AUTH_KEY=<abuse.ch key>
PILLAR_HUB_OTX_API_KEY=<OTX key>
PILLAR_HUB_WEB_ROOT=/var/www/pillar-hub
PILLAR_HUB_PUBLIC_KEYS=<base64 ed25519 public key>[,<second key>]
```

`PILLAR_HUB_PUBLIC_KEYS` is the key set the **publisher** uses to re-verify a
snapshot before it goes live. It is the same list clients pin, and it is how
rotation works: add the new key here and on every client, wait, then retire the
old one.

The private key is **not** in this file. It never is.

### Rule collection (`collect --only rules`)

The hub ships a **curated** YARA pack built from pinned public repositories, not the
upstream YARAify dump. `pillar-hub collect --only rules` fetches each source declared
in [`pillar_hub/collect/rules/sources.toml`](../pillar_hub/collect/rules/sources.toml)
at its pinned commit, filters it, compiles every file on its own, and writes the
structured tree the builder ships:

```
<STATE_DIR>/rules/INDEX.json
<STATE_DIR>/rules/NOTICE.txt
<STATE_DIR>/rules/<source_id>/<original relative path>.yar
```

That tree is the byte source for `yara-rules.tar.zst`, so the metadata a client
receives always describes the exact rules shipped beside it. The upstream YARAify
pack is **off by default** (`PILLAR_HUB_YARAIFY_ENABLED=false`): it was 61.4 % of the
published bundle, it is Windows-PE oriented, and its broad rules are a proven
false-positive source. See [`collector-audit.md`](collector-audit.md) for the numbers
and [`handoff-rules-v1.md`](handoff-rules-v1.md) for the HC-2/HC-3 layout.

Relevant settings:

| Setting | Default | What it does |
|---|---|---|
| `PILLAR_HUB_YARAIFY_ENABLED` | `false` | Ship the upstream YARAify pack too. The corpus gate and the denylist still apply to it. |
| `PILLAR_HUB_RULES_DIR` | `<STATE_DIR>/rules` | The structured rule tree. When it holds `INDEX.json` the builder ships it and ignores the legacy flat YARAify directory. |
| `PILLAR_HUB_IOC_TYPES` | `url` | Non-hash indicator types allowed into the `iocs` part. The client's only matcher consumes hashes; `url,domain,hostname,ipv4` restores the old behaviour. |
| `PILLAR_HUB_QA_ACCEPT_RULE_DROP_REASON` | *(empty)* | A stated reason that exempts **only** the `yara-rules` part from the item-drop floor. Recorded in the manifest's signed `qa` block. Empty means the drop is refused. |

**Changing a pin is a deliberate act.** Edit `sources.toml` with the new 40-hex commit
SHA and re-run the collector. A branch, a tag or an abbreviated SHA is rejected — a
moving ref is the supply-hole that pinning exists to close.

Every other setting, with defaults, is in section 9 of
[`CONTRACT.md`](CONTRACT.md#9-pillar_hubsettingspy-and-pillar_hubloggingpy--parent-owned).

---

## 4. First snapshot, by hand

Run the whole lifecycle once interactively before trusting the timers.

### 4.1 Collect

```sh
sudo -u pillar-hub /opt/pillar-hub/venv/bin/pillar-hub collect --once
```

Prints one item count per feed. A `-1` means that feed failed and the last good
data stays in place — collecting never aborts on one bad upstream.

### 4.2 Build

```sh
sudo -u pillar-hub /opt/pillar-hub/venv/bin/pillar-hub build --channel stable
```

Writes `v000001-<timestamp>Z/` under the build root and prints each part's size.
Note the directory it prints; the next commands need it.

### 4.3 Gate

```sh
pillar-hub qa --snapshot <built dir>
```

This is the check that matters. It verifies every part against the manifest,
loads the WAF pack, compiles the YARA pack, and **scans the benign corpus**:
if any candidate rule flags a WordPress theme, a Google Tag Manager snippet or a
domain-migration `.htaccess`, the build fails and must not be signed. It also
refuses a snapshot whose item counts collapsed versus the previous one, which is
what catches a truncated upstream download silently emptying the blocklist.

Exit code 0 means safe to sign. Anything else means fix it.

### 4.4 Sign — on the offline machine

Copy the unsigned snapshot directory to the offline machine, then:

```sh
pillar-hub sign --snapshot <built dir> --key /media/offline/signing.key
```

It prints the public key so you can confirm it matches the pinned list. Nothing
here needs network access.

### 4.5 Publish

Copy the signed directory back and:

```sh
pillar-hub publish --snapshot <built dir> --channel stable
```

The publisher verifies the signature itself before writing anything, copies the
snapshot into the web root atomically, and updates `channels/stable.json`
**last**. A client therefore never sees a pointer to a half-written snapshot.

---

## 5. Automation

Two timers, installed by `deploy/hub/install.sh`:

| Unit | What it runs |
|---|---|
| `pillar-hub-collect.timer` | `pillar-hub collect --once`, every 5 minutes |
| `pillar-hub-collect@.service` (template) | the actual collection unit |

Build + QA can run on the same timer once you trust the pipeline. **Keep
`sign` manual**: a pipeline that signs automatically is a pipeline that can
publish a bad bundle at 3 a.m. without a human in the loop. Sign on a schedule
you choose, or in CI behind a protected secret.

---

## 6. Client side (in the Pillar repo)

The client work lives in Pillar, not here — see
[`HANDOFF-to-Pillar.md`](HANDOFF-to-Pillar.md). Once it lands, a cPanel server
needs only:

```sh
PILLAR_INTEL_SOURCE=hub
PILLAR_HUB_URL=https://hub.example.net/pillar/
PILLAR_HUB_PUBKEYS=<base64 public key>
PILLAR_HUB_CHANNEL=stable
```

and **no** abuse.ch or OTX key at all. That is the acceptance criterion the hub
exists to meet.

---

## 7. Operations

### Roll a channel back

```sh
pillar-hub rollback --channel stable --version 122
```

One command, no rebuild, no re-sign. The snapshot directory is still on disk
until `prune` removes it.

### Canary before stable

```sh
pillar-hub publish --snapshot <dir> --channel canary
```

Point two or three servers at `PILLAR_HUB_CHANNEL=canary`, watch them, then
publish the same signed snapshot to `stable`. The signature covers the manifest,
so the identical bytes can go to both channels.

### Prune

```sh
pillar-hub prune --keep 5
```

Never removes a version any channel points at, nor the `previous` of the latest.

### Status

```sh
pillar-hub status
```

Channel pointers, published versions, per-feed sync state, and whether a signing
key and public keys are configured.

---

## 8. When things go wrong

| Symptom | Cause | Fix |
|---|---|---|
| `qa` fails on the benign corpus | a candidate rule is too broad | fix the rule; this is the gate doing its job |
| `qa` fails on item drop | an upstream download was truncated | re-run `collect`, rebuild |
| `publish` refuses | `manifest.sig` missing or wrong key | re-sign with the offline key; check `PILLAR_HUB_PUBLIC_KEYS` |
| Clients keep an old version | they reject `version <= installed` or the manifest expired | build a new version; check `expires_at` |
| Clients stop updating entirely | TLS expiry, DNS, nginx 5xx | clients keep scanning on the last good snapshot; fix the transport |
| A bad bundle still got out | QA gap | `pillar-hub rollback`, then close the gap with a test |

Clients **never** stop scanning because the hub is down. Fail-open on the request
path is a hard rule in Pillar; the hub is no exception.

---

## 9. Legal before you serve anyone else

The hub **redistributes** abuse.ch data. Section 7 of `PILLAR-HUB-AGENTS.md`
lists what a human must confirm in writing before the hub serves a server you do
not own — abuse.ch fair use and redistribution terms, OTX and YARAify terms, the
no-AI-training clause, and a privacy statement covering hub access logs. See
[`security-model.md`](security-model.md).

Until that is closed: run the hub only for infrastructure you operate.
