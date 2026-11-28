# Pillar Hub — security model

The hub is a **supply-chain point**: one bad bundle reaches every cPanel server
you run. This document is the threat model and the control for each threat. It
is a living document; the legal checklist at the end is a human task, not
something an agent can close.

See also `PILLAR-HUB-AGENTS.md` §6 (the design) and [`hub.md`](hub.md) §9.

---

## 1. Threat and control

| # | Threat | Control | Where it lives |
|---|---|---|---|
| T1 | Hub or CDN compromised; attacker serves malicious hashes/rules (for example a hash list that quarantines every customer's `index.php`) | **ed25519 signature over the manifest; the private key never touches the hub server.** The hub holds only the public key and unsigned build output. Signing is a separate step on a different trust boundary. | `pillar_common/bundle.py`, `pillar-hub sign` |
| T2 | Replay of an old, validly signed bundle (rollback attack) | Client refuses `version <= installed_version`. | `check_acceptance()` |
| T3 | Attacker blocks updates so clients keep stale (but valid) data — freeze attack | Mandatory `expires_at` in every manifest; a client warns when stale. Never silently trusted forever. | `check_acceptance()` |
| T4 | Key compromise or rotation | Clients accept a **list** of pinned keys. Ship the new key in a release, wait for the fleet, retire the old one. No flag day. | `load_public_keys()`, `verify_signature()` |
| T5 | Malformed or hostile archives (zip bomb, `../` member, absolute path, symlink member) | Size and count caps, path flattening, no symlinks, no absolute paths, no `..` on either side. The builder must never *create* such a member either. | `builder.py`, client extraction |
| T6 | A bad but correctly signed bundle (human error) | QA gate before signing; `canary` channel first; one-command rollback. | `qa.py`, `pillar-hub rollback` |
| T7 | MITM on the wire | HTTPS **and** signature. TLS alone is not authentication of the payload: a compromised CDN terminates TLS. | `publisher.py`, nginx config |
| T8 | A poisoned hash causing mass quarantine | Policy already requires more than a hash for most heuristics, but a hash match alone is `MALICIOUS`. Add a hash **allowlist** on the client and a hub-side safe-hash list (known-good CMS core/plugin files) applied in the builder. **Not yet implemented** — tracked below. | client + builder |
| T9 | Secret leak through logs (the abuse.ch key travels in the URL *path*) | Every keyed request goes through `get_scrubbed`; hub logging scrubs known secrets and `key=value` shapes. A test asserts a failing keyed request leaves no key in the log. | `pillar/intel/fetch.py`, `pillar_hub/logging.py` |
| T10 | Hub access logs identifying servers | Logs keep timestamp, token id, version served — nothing else. Retention documented publicly. | nginx config, §5 |

## 2. Why the signature, not just TLS

Every client already talks to the hub over HTTPS. If TLS were the only control,
compromising the origin, the CDN, or a CA would let an attacker serve arbitrary
detection data — including a hash list that would quarantine every customer's
`index.php`. The signature makes the *payload* independently trustworthy: the
client verifies it against a key pinned at install time, over bytes that never
pass through the hub server in a form the hub can alter.

The signature covers the **exact bytes** of `manifest.json`, which in turn carries
the SHA-256 and size of every part. So one 64-byte signature authenticates the
whole snapshot.

## 3. The manifest schema is closed

A manifest with an unknown top-level field, an unknown part key, or an unknown
schema version is rejected outright. Two reasons:

- an attacker cannot add a field that a future client might interpret;
- an older client cannot half-understand a newer bundle and act on part of it.

The part `file` entry must be a **bare filename** — no `/`, no `\`, no `..` — so
a malicious manifest cannot point a client at a path outside the snapshot
directory.

## 4. What the signing key is, and where it lives

A 32-byte ed25519 seed. Either that raw form or a PEM ed25519 private key is
accepted. It is written only by `pillar-hub keygen`, which refuses to overwrite
an existing file and sets mode `0600`.

Rules:

- it is never written by the hub, never logged, never in this repo;
- it is never on the hub server;
- `pillar-hub sign` needs no network and no web root, so it runs on a laptop,
  a hardware token or a protected CI runner;
- losing it means shipping a new public key to every client, so back it up
  offline;
- leaking it means revoking it everywhere, which is why rotation accepts a list.

`.gitignore` excludes `*.key`, `*.pem` and `signing-keys/`.

## 5. Access control (spec §6.4)

Two options:

- **Option A (default): public static files, no auth.** Simplest. Anyone can
  download the detection data.
- **Option B: per-server bearer token or mTLS.** Lets you revoke a server and
  rate-limit. Use it if the legal check says the data must not be freely
  redistributable.

The token is a `SecretStr`, never logged, and identifies a server **only** for
access control. Hub access logs keep the timestamp, the token id, and the version
served — nothing about the server's contents.

The nginx site in `deploy/hub/nginx-pillar-hub.conf` carries the Option-B block
as commented configuration, so turning it on is a deliberate edit rather than a
rewrite.

## 6. Known gaps

- **Hash allowlist (T8) is not implemented yet.** The builder applies no
  safe-hash list, and the client has no hash allowlist. Until it exists, a
  poisoned hash entry is a mass-quarantine risk mitigated only by the fact that
  hash matches come from upstream feeds you already trust.
- **The QA PCRE2 check is a representability check, not a real PCRE2 compile.**
  `qa.py` rejects patterns the C extension's line format cannot carry (literal
  newlines, comment-start ids) and Python-`re`-validates the rest, but it does
  not execute PHP. Real PCRE2 coverage stays in the Pillar repo's `phpt` suite.
  This is documented in the module docstring rather than faked.
- **Deltas are not implemented.** Every publish is a full snapshot. The design
  says to add deltas only after measuring the real hash-list size; a conditional
  GET on the channel pointer already makes an unchanged sync one tiny request.

## 7. Legal and privacy checklist — a human must close this

This cannot be closed by code. Before the hub serves **any server you do not
own**:

1. **abuse.ch redistribution.** abuse.ch data is under their Fair Use
   Principles: not-for-profit use within limits, and commercial use of
   MalwareBazaar/URLhaus/ThreatFox may need a Spamhaus subscription. A hub that
   redistributes this data to servers you do not own may count as redistribution
   or commercial use. Confirm in writing, or run the hub only for infrastructure
   you operate.
2. **If redistribution is not allowed**, fall back to the hybrid: the hub ships
   only data you may redistribute (your own YARA/WAF rules, the seed ML model,
   derived allowlists) and each client keeps fetching the restricted feeds itself.
3. **No AI training.** "No AI training on abuse.ch data without written consent"
   applies to the hub too. The seed model must be built only from the
   hand-written corpus, never from hub hash data.
4. **OTX and YARAify terms.** OTX has its own terms; YARAify/YARAhub is
   TLP:WHITE only. Record the conclusions here.
5. **Privacy statement.** Publish: pull-only, no telemetry, and the hub access
   log retention period.
6. **Access log retention** is configured and enforced.

Until items 1 and 5 are closed: run the hub only for infrastructure you operate.
