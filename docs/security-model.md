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
| T11 | **A compromised or malicious rule source.** The hub downloads YARA rules from third-party GitHub repositories; whoever controls one controls detection content that reaches every client. | **Pinned to a full 40-hex commit SHA** — a branch, tag or abbreviated SHA is rejected, so upstream cannot change the bytes under us. **Nothing from a source is executed**: archives are read as bytes, only `yara.compile` touches rule text (no `exec`, `import`, shell or git hooks). Hostile archives are refused on both sides: no symlinks, no `..`, no absolute paths, no drive letters, plus member/size caps. Every shipped file's `sha256` is recorded in `INDEX.json` and re-verified by QA. Each source compiles in its own directory, so one source cannot `include` another's files. Per-rule licence must be stated or the rule is excluded. Runs as unprivileged `pillar-hub` under a hardened unit. | `pillar_hub/collect/rules/{sources,fetch,normalize,compile_check,index}.py`, `pillar_hub/qa.py`, `pillar-hub-rules.{service,timer}` |
| T12 | **A broad upstream rule quarantines benign customer files.** A YARA match is strong evidence on its own, so one over-broad rule condemns files on every client at once. | Benign-corpus gate blocks the publish; a snapshot whose rules flag the corpus is refused even if the manifest says so. A manual denylist (`pillar_hub/data/yara-rule-denylist.json`) removes a condemned rule *with the evidence recorded*, and denied rules are pruned from the shipped `INDEX.json` so the index never names a file the archive lacks. Only a source with **zero** corpus hits may be tier `core` — the client treats `core` as built-in reliability. This is live: three upstream rules are already denylisted for matching Google Tag Manager snippets and an embedded-maps page. | `qa.py`, `builder.py`, `data/yara-rule-denylist.json` |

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

- **The benign corpus is 42 synthetic files, and that limits what the gate proves.**
  It is the basis of the false-positive gate and of every denylist entry, so
  "0 malicious verdicts" means "these rules do not match *this* corpus", not
  "these rules are safe on a real WordPress site". Two consequences follow, and
  both are visible in the current bundle:

  * **no source can honestly be tier `core` yet** — `core` requires a zero-hit
    proof, and a 42-file hand-written corpus cannot supply one for rules written
    against the open web. Everything shipped is `extended`, which the client
    reports rather than acts on. That is the safe default, not an oversight.
  * the denylist entries are real, but the *absence* of an entry is weak evidence.
    `common_unix_commands` matched 34 of 42 files and was obviously unshippable;
    a rule that matches one real plugin's markup might slip through.

  The fix is a corpus built from actual WordPress core releases
  (Recent versions from wordpress.org), popular plugins and themes, fetched by
  hash and stored outside the repo. Until then the gate is a floor, not a
  guarantee, and `core` stays unclaimed.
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
- **Rule licences are NOT resolved, and this document does not claim they are.**
  The curated YARA pack mixes **DRL-1.1** (attribution mandatory), **LGPL-3.0**,
  **GPL-3.0** and **per-rule** YARA Forge licences into an Apache-2.0 project.
  `NOTICE.txt` is generated from `sources.toml` and ships inside the archive, and
  `INDEX.json` records each source's licence, so the attribution exists — but the
  *legal decision* is a human one. Status: **menunggu tinjauan manusia.** See §7
  item 7 and `docs/handoff-rules-v1.md` §7.
- **A rule whose licence metadata is missing or unclear is excluded**, never
  shipped on the assumption that it is probably fine. In the YARA Forge core pack
  that drops ~2,849 of 5,078 rules (including every rule whose only licence field
  is `license_url = "N/A"`). An empty source is acceptable; a wrong-licence one is
  not.
- **`signature-base`'s GitHub SPDX is `NOASSERTION`** while the repository carries
  DRL-1.1 text. Recorded as `DRL-1.1` with the discrepancy noted in
  `sources.toml`; a human must confirm.
- **`php-malware-finder` is archived upstream** and currently contributes no rules
  (its only kept file needs a whitelist `include` that the HC-2 layout excludes, so
  it is rejected with that reason). It will never receive fixes; a human should
  decide whether to keep the pin.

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
7. **Rule licences.** The curated YARA pack mixes DRL-1.1, LGPL-3.0, GPL-3.0 and
   per-rule YARA Forge licences into an Apache-2.0 project. Attribution ships in
   `yara-rules/NOTICE.txt` and per-source licence strings ship in
   `yara-rules/INDEX.json`, so the notice is present — but **whether a copyleft
   rule pack may be redistributed inside an Apache-2.0 bundle has not been decided
   by a human.** Status: **menunggu tinjauan manusia.** Until it is closed, the
   rule pack is for infrastructure you operate, not for redistribution.

Until items 1 and 5 are closed: run the hub only for infrastructure you operate.
