# Pillar Hub

The central threat-intel hub for [Pillar](https://github.com/FosterG4/Pillar).

One server pulls the upstream feeds, builds the detection data (hashes, IOCs,
YARA rules, WAF rules, seed ML model) and publishes a **signed, versioned
snapshot**. Every cPanel server then only downloads that snapshot.

```
 upstream feeds                  HUB (one server)                              CLIENTS (every cPanel server)
 ------------------            ------------------------------------           ---------------------------------
 MalwareBazaar  --\             collector   (reuses pillar/intel/*)            pillar-intel.timer (existing, 15 min)
 URLhaus        ---+--> pull -> hub DB (IntelCache SQLite)                       |
 AlienVault OTX ---|            builder     (snapshot + manifest)               v
 YARAify        --/             QA gate     (benign corpus, schema, size)      pillar/intel/hub.py  (NEW feed source)
 own rules/model -------------> signer      (ed25519, key kept OFFLINE)          | GET manifest (ETag)  -> verify sig
                                publisher   (static files)  --- HTTPS --------->  | GET parts            -> verify hashes
                                 |                                               | stage -> atomic swap -> reload
                                 +--> nginx / object storage / CDN               v
                                                                              IntelCache + yara-rules/ + waf rules + ml/
```

**The hub is its own server.** It is not a cPanel host, it shares no filesystem
with any client, and it serves *static files only* — no application server on
the hot path.

## Why a hub

Today every server runs its own `IntelScheduler` with its own abuse.ch / OTX
keys, so N servers means:

- N times the load against the abuse.ch fetch limits,
- N places to leak a key (the abuse.ch auth key sits in the URL path),
- a rule fix needs a **code release on every server** instead of a data release,
- no single place to run the benign-corpus false-positive gate before anything
  reaches a customer.

## What it is not

- **No telemetry.** No customer file, hash, URL or request is ever uploaded.
  The README's "pull-only" promise holds.
- **No per-site ML baselines.** They stay on the client; they hold site-specific
  traffic statistics.
- **Not a replacement for standalone mode.** `PILLAR_INTEL_SOURCE=standalone`
  stays the default and keeps working unchanged.
- **Not real-time push.** Polling is enough; intel cadence today is 5–60 min.

## Install

See [`docs/hub.md`](docs/hub.md) for the full deployment guide and
[`deploy/hub/README.md`](deploy/hub/README.md) for the server-side runbook.

```sh
# 1. the hub needs the Pillar client package (for the feed clients and engines)
git clone https://github.com/FosterG4/Pillar.git /opt/pillar-src
python3 -m venv /opt/pillar-hub/venv
/opt/pillar-hub/venv/bin/pip install -e /opt/pillar-src
/opt/pillar-hub/venv/bin/pip install -e .

# 2. collect once, then on a timer
pillar-hub collect --once

# 3. build, gate, sign (offline), publish
pillar-hub build
pillar-hub qa --snapshot <built dir>
pillar-hub sign --snapshot <built dir> --key /offline/signing.key
pillar-hub publish --snapshot <built dir> --channel stable
```

## The lifecycle is split on purpose

| Command | Trust domain | What it can touch |
|---|---|---|
| `collect` | networked hub | upstream feeds, hub cache DB |
| `build` | hub | cache DB, build root |
| `qa` | hub | build root; **refuses** to let a bad snapshot through |
| `sign` | **offline** | the private key; no network, no web root |
| `publish` | hub | web root (static files) |
| `prune` / `rollback` | hub | web root |

The signing key is the whole supply chain: a bad bundle reaches every server.
It is therefore kept **offline**, and `pillar-hub sign` is designed to run on a
laptop or in a protected CI step, not on the hub server. The hub holds only the
public key.

## Bundle format

See [`docs/CONTRACT.md`](docs/CONTRACT.md) §1 for the frozen schema. In short:

```
/channels/stable.json                       {"latest": 123, "manifest": "..."}
/snapshots/v000123-20261128T093000Z/manifest.json         (signed)
/snapshots/v000123-20261128T093000Z/manifest.sig          (ed25519, raw 64 bytes)
/snapshots/v000123-20261128T093000Z/hashes.sha256.bin.zst
/snapshots/v000123-20261128T093000Z/iocs.jsonl.zst
/snapshots/v000123-20261128T093000Z/yara-rules.tar.zst
/snapshots/v000123-20261128T093000Z/waf-rules.json
/snapshots/v000123-20261128T093000Z/waf-rules.txt
/snapshots/v000123-20261128T093000Z/ml-supervised.json
```

Yesterday's snapshot stays on disk, so one command rolls a channel back.

## Security model

The hub is a supply-chain point, so the controls are not optional:

| Threat | Control |
|---|---|
| Hub or CDN compromised, attacker serves malicious rules | **ed25519 signatures, private key offline**; the hub holds only the public key |
| Replay of an old bundle | client refuses `version <= installed` |
| Freeze — updates blocked forever | mandatory `expires_at`; health warns when stale |
| Key compromise or rotation | clients pin a **list** of keys; ship the new key before retiring the old |
| Malformed or hostile archives | size/count caps, path flattening, no symlinks, no `..` |
| A bad but correctly signed bundle (human error) | QA gate, `canary` channel first, one-command rollback |
| MITM | HTTPS **and** signature; TLS alone is not enough |
| A poisoned hash causing mass quarantine | hash allowlist on the client, hub-side safe-hash list in the builder |

## Legal

Before the hub serves a server you do not own, a human must close the checklist
in `PILLAR-HUB-AGENTS.md` §7 — abuse.ch fair-use and redistribution terms, OTX
and YARAify terms, and the "no AI training on abuse.ch data" clause. Until then,
run the hub only for infrastructure you operate. See
[`docs/security-model.md`](docs/security-model.md).

## Development

```powershell
cd D:\project\Pillar-hub
.\.venv\Scripts\python.exe -m pytest -o addopts= tests/hub -q
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m mypy pillar_common pillar_hub
```

`docs/CONTRACT.md` is the interface contract every module builds against — read
it before changing a public signature.
