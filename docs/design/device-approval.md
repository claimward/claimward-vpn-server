# Device approval: only administrator-approved machines may use the VPN

Status: **design, decisions taken (section 10b), implementation in progress**. Nothing in this document exists in the
code yet. Line references are to `claimward-vpn-server` at `1aee187`
(latest tag: v0.14.1) and to `claimward-vpn-client` `origin/main` as
read on 2026-12-14.

## 1. Scope and decisions already taken

Decisions of the project owner (2026-12-14), which this design takes as fixed:

- Machines are approved by an **administrator**. No MDM and no hardware
  attestation for now.
- Identity providers are OIDC.
- The deployment is **two mutually independent OpenBSD servers**: no shared
  database, no replication. The client fails over from one to the other
  (separate work in `claimward-vpn-client`: an ordered group of equivalent
  servers).

What the design adds: a per-machine identity key that cannot be copied off
the machine, a proof made with that key on every enrollment, and a list of
approved machine keys, signed offline by the administrator, that each server
reads.

## 2. Threat model

### 2.1 What exists today

- The app generates the WireGuard key pair and keeps the private key in the
  user's secret store; it hands it to the helper in `ConnectSpec`
  (`pkg/hproto/hproto.go`). The key is copyable by any process of that user,
  so it says nothing about the machine.
- `POST /api/v1/enroll` (`internal/api/api.go:301-418`) admits any key
  presented by an authenticated, registered identity that is a member of the
  tenant, within `MAX_DEVICES_PER_SUBJECT` (`api.go:356-357`).
- Request bodies are size-bounded and strict: `decode()` uses
  `MaxBytesReader(…, 1<<16)` and `DisallowUnknownFields()`
  (`api.go:530-532`).
- Server state is in memory only and the OpenBSD child runs under
  `pledge("stdio rpath inet dns")` with `unveil` of a fixed set of read-only
  paths (`cmd/claimward-server/privsep_openbsd.go:26`, `:140-169`). The
  server cannot write a file.

Consequence: valid OIDC credentials are sufficient to join the VPN from any
computer. That is the gap this design closes.

### 2.2 Assets

1. Network access granted by a tunnel (the tenant's routes).
2. The approved-device list: its integrity (who is on it) and its freshness
   (who was removed).
3. The administrator's signing key.
4. Each machine's identity key.

### 2.3 Adversaries and what the design does about each

| # | Adversary | Capability | Outcome with this design |
|---|---|---|---|
| A1 | Credential thief | Valid OIDC session of a legitimate user (phishing, token theft), own computer | Refused: the thief's machine key is not on the list. Their attempt shows up as a pending request the administrator does not recognise. |
| A2 | Legitimate user, unapproved computer | Own credentials, personal laptop | Refused until an administrator approves that machine. |
| A3 | User-level malware on an approved machine | Reads the user's secret store, talks to the helper socket | Cannot copy the machine key. Can still use the VPN **from that machine**. Can copy the WireGuard private key unless the helper holds it (section 7.6). |
| A4 | Root on an approved machine | Everything on that machine | Can use the machine key in place (sign proofs), cannot export it. Out of scope beyond that: without attestation, approval certifies the machine, not the state of its software. |
| A5 | Thief of an approved machine | The hardware, powered off | Needs an OIDC login as well. The administrator revokes the entry (section 7.5). |
| A6 | Network attacker | Observes or relays TLS-protected traffic; holds a captured proof | A proof is bound to one server, one request, one WireGuard key, one bearer token and a server nonce (section 4.3). |
| A7 | Compromise of one server or of its `admin-token` | Reads memory, serves the admin API | Cannot approve a machine for the **other** server: servers hold no signing key. The compromised server can of course admit anyone to itself. |
| A8 | Attacker on the list's distribution path | Replaces the file on a server with another validly signed one | Can only replay an older signed list: bounded by the version floor and by list expiry (section 6.4). |
| A9 | Dishonest legitimate user at approval time | Runs a modified client that presents a software key as the machine key | **Not prevented** (see 2.4). |

### 2.4 Non-goals and accepted residual risk

- **No proof that the key is in hardware.** Without attestation the server
  sees a P-256 public key and a signature; it cannot tell a Secure Enclave
  key from a file. The trust anchor is the administrator's act of approving
  a fingerprint read **on the machine itself**. A9 can therefore have a
  copyable key approved and move it to another computer. Closing this needs
  attestation (EK-based TPM attestation, Apple Managed Device Attestation),
  which is excluded for now; the wire format leaves room for it
  (section 4.2, `att`).
- **No device posture** (disk encryption, patch level, EDR).
- **A compromised server** is not constrained by a check it runs itself.
- Hiding from an authenticated user whether their machine is unknown or
  revoked is not a goal; the two cases have distinct error codes.

## 3. Point 1 — the machine identity key

### 3.1 The key

One ECDSA **P-256** key pair per machine, created inside the platform's key
hardware and marked non-exportable:

| Platform | Store | Required properties |
|---|---|---|
| macOS | Secure Enclave | Created in the enclave, permanent, usable without user presence by the helper |
| Windows | TPM 2.0 through the Microsoft Platform Crypto Provider (CNG) | Machine key, export policy: none |
| Linux | TPM 2.0 through `/dev/tpmrm0` | Created by the TPM under the owner hierarchy's storage key with `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `sign`, not `restricted` |

Why these properties, from the sources opened:

- Secure Enclave: Apple states it "is designed to keep sensitive user data
  secure even when the Application Processor kernel becomes compromised"
  [APPLE-SE]. It is present on all Apple silicon Macs and on Intel Macs
  with a T2 chip, and on 2016-2017 Touch Bar MacBook Pro (T1) [APPLE-SE].
- TPM 2.0: an object with `fixedParent` and `fixedTPM` both SET "was created
  on a specific TPM and no duplicate of the object is possible"
  [TPM-P1 §23.6, Table 23]. An asymmetric key must have its private part
  generated by the TPM for this to hold: "an asymmetric key is required to
  have its private key generated by the TPM or the object can be imported.
  If it is imported, *fixedTPM* will not be SET" [TPM-P1 §25.2.3]. The key
  is an unrestricted signing key because it signs data produced outside the
  TPM [TPM-P1 §25.1.5, Table 25].
- Windows: the Platform Crypto Provider is the KSP that puts a private key
  under TPM protection, and Microsoft's own caveat applies to us exactly:
  without attestation "there was no guarantee that a key is actually
  protected by a TPM (someone can easily spoof a software KSP as a TPM KSP
  with local administrator credentials)" [MS-TPMKA]. That is residual risk
  A9 in Microsoft's words. Note for later: Windows TPM key attestation "only
  works for RSA keys" [MS-TPMKA], so adding attestation on Windows will mean
  a second, RSA key, not this one.

P-256 is the common denominator: the task brief states that the Secure
Enclave holds only P-256 keys. Apple's developer page that documents this
restriction could not be read during this design (it returned only its
title), and the Platform Security guide does not name curves, so **the first
client task is a spike that confirms it** together with the daemon question
in 3.2. A WireGuard (Curve25519) key cannot live in these stores; hence a
separate key that **signs** a statement about the WireGuard key.

### 3.2 Who holds it: the helper

The helper, not the app.

- The helper already performs every exchange with the server (enroll,
  heartbeat, re-enroll) and is the only component whose behaviour the
  machine's administrator bounds (server approval, client v0.11).
- A key held by the app would be one key **per user account**: reachable by
  every process of that user, and a machine with three accounts would be
  three "machines" to approve.
- A key held by root/SYSTEM is one key per machine and is unreachable for
  A3.

Cost and risk: on macOS a root LaunchDaemon has no user keychain; whether a
daemon can create and use a permanent Secure Enclave key without a logged-in
user's data-protection keychain is **not established** by anything opened
for this design. It is the first thing to prove (client PR C3 starts with a
spike). If it cannot, the fallback on macOS is a key created in the
enclave by a per-machine agent with an access group restricted to the
helper's code signature; the wire protocol is unaffected.

The helper never returns the private key or a handle to it over its socket;
it exposes one new read-only action, `machine`, returning the public key,
its fingerprint and the protection class.

### 3.3 No TPM / no Secure Enclave

Recommendation: **refuse by default**, with a double opt-in for a software
key.

- Default: the helper reports `machine_key_unavailable` and enrollment on a
  server that requires approval fails with a clear message.
- Opt-in, both required:
  1. on the machine, root sets `allow_software_machine_key` in the helper's
     root-only configuration; the key is then a P-256 key in a root-only
     file;
  2. on the list, the administrator's entry for that machine says
     `"protection": "software"`.
- The proof carries the protection class the client declares (`prot`). The
  server refuses a proof whose declared class differs from the list entry
  (`device_protection_mismatch`). This is a consistency check for honest
  clients and a prompt for the administrator, **not** a security boundary:
  the value is self-declared (2.4).

A software key is copyable by root on that machine. The administrator who
writes `"software"` accepts for that entry exactly the situation the feature
exists to remove; the list makes that visible and countable.

## 4. Point 5 (part 1) — the proof

### 4.1 Transport: a header, not a body field

`Claimward-Device-Proof: <compact JWS>` on `POST /api/v1/enroll`.

A new field in `EnrollRequest` would make every existing server answer
`400 bad_request` (`DisallowUnknownFields`, `api.go:530-532`). A header is
ignored by a server that does not know it, so a new client works unchanged
against an old server. The construction follows DPoP [RFC9449 §4.2], adapted;
it is not DPoP and does not claim conformance.

### 4.2 Content

JOSE header:

| Field | Value |
|---|---|
| `typ` | `claimward-device-proof+jwt` (never `JWT`, so the token cannot be confused with an identity token; same precaution as `wireguard-peers+jwt` in `go-authn/wireguard` `list.go`) |
| `alg` | `ES256`, nothing else accepted |
| `jwk` | the machine public key: `kty` `EC`, `crv` `P-256`, `x`, `y` only |

Claims:

| Claim | Meaning | Server check |
|---|---|---|
| `htm` | HTTP method | equals the request's |
| `htu` | target URI without query | equals `DEVICE_APPROVAL_ORIGIN` + path after normalisation (below). The server has no notion of its own public URL today; this new setting is mandatory when approval is on. Each of the two servers has its own origin, so a proof for one is void at the other. |
| `iat` | creation time | within ±60 s of server time |
| `nonce` | server nonce | valid, unexpired (4.3) |
| `wg` | WireGuard public key | equals `public_key` in the body |
| `ath` | base64url SHA-256 of the bearer token | equals the hash of the presented token; binds the proof to the identity session, as DPoP's `ath` does [RFC9449 §4.2] |
| `prot` | `secure-enclave`, `tpm` or `software` | equals the list entry's `protection` |
| `att` | reserved for a future attestation statement | must be absent in this version |

**Encodings (normative).**

- `htu` is compared as RFC 3986 §6.2.2/§6.2.3 normalised strings: scheme and
  host lower-cased, the default port (`:443`) dropped, no userinfo, no query,
  no fragment, no dot-segments, no trailing-slash folding (the path is
  `/api/v1/enroll`, byte for byte). The server normalises both its
  `DEVICE_APPROVAL_ORIGIN` (refused at start if it carries a path, query or
  userinfo, or is not `https`) and the claim, then compares the two strings
  for equality; the client may therefore send its configured URL as is. A
  reverse proxy that rewrites the path or the host is unsupported.
- `jwk.x` and `jwk.y` are base64url without padding and decode to exactly 32
  bytes [RFC7518 §6.2.1.2]; anything else (padding, standard alphabet,
  another length, leading zero bytes dropped) is refused, so a point has one
  encoding. Keys are compared by fingerprint (4.4), never as strings.
  Tombstone `fingerprint` is 64 lower-case hex characters; `ath` is base64url
  without padding.
- `typ` is compared as exact, case-sensitive bytes against the full value
  given in this document, with no `application/` prefix and no
  abbreviation (a stricter reading than [RFC7515 §4.1.9], deliberately: one
  accepted spelling).
- Header members accepted: the proof, `typ`, `alg`, `jwk`; the list, `typ`
  and `alg` only. `kid` and every other member are refused on both. The list
  verifier tries each key of the keys file (6.3).

Verification is strict and bounded: exactly one such header (as
[RFC9449 §4.3] requires of DPoP), at most 2048 bytes, three JWS segments,
unknown header fields or claims refused, the point must be on the curve, the
signature must be the 64-byte `r||s` form, low-level parsing done before any
signature work. The verifier is a parser of attacker-controlled input and
gets a fuzz target with a committed corpus.

### 4.3 Freshness and replay

[RFC9449 §11.2] describes the attack that matters here: whoever controls the
client "can pre-generate DPoP proofs for specific endpoints arbitrarily far
into the future"; the countermeasure is "server-provided nonce values that
are not predictable by attackers". For us the attacker is A3/A4 with brief
access to an approved machine, minting proofs for later use elsewhere. A
timestamp alone does not stop that, so the nonce is mandatory.

- The server answers a proof with no nonce or a stale one with
  `401 use_device_nonce` and the header `Claimward-Device-Nonce`. The client
  retries once with it. Every successful response also carries a fresh
  nonce. A client that has none yet signs the proof without a `nonce` claim
  (or an empty one) and gets that same 401, the proof being judged no
  further.
- Nonces are stateless: `base64url(expiry || HMAC-SHA-256(k, expiry))` with
  `k` drawn at start and kept in memory, lifetime 120 s. Nothing to store,
  nothing to exhaust, and a restart only costs clients one retry. "Nonce
  values MUST be unpredictable" [RFC9449 §8]: they are, to anyone without
  `k`.
- No `jti` cache. Within the 120 s a captured proof can be replayed only
  together with the same bearer token, to the same server, for the same
  WireGuard key, and the effect is the enrollment that already happened.
  A cache would add attacker-reachable state for no gain. (DPoP makes `jti`
  mandatory; this is one of the deliberate differences.)

Pre-generation is thus limited to 120 s and to a nonce the attacker had to
fetch while still on the machine.

### 4.4 Fingerprint

`fingerprint = SHA-256(0x04 || X || Y)`, the 65-byte uncompressed point.
Lists and logs carry the full public key. Humans compare the **short form**:
the first 100 bits in base32 (RFC 4648 alphabet, upper case), in four groups
of five, prefixed: `CW-K7QF2-9XM4T-B3HLA-ZP6RD`. Forging a key that matches
a given short form costs about 2^100 key generations.

## 5. Point 2 — the approval workflow

States of a machine key, as seen by a server: **unknown → pending →
approved → revoked**. Only `approved` and `revoked` are durable, and they
live in the signed list. `pending` is a convenience held in a server's
memory.

1. **Request.** The user signs in and connects. The helper sends the proof.
   The server verifies the identity as today (`registered()`, tenant
   membership) and then the proof. The key is not on the list: the answer is
   `403 device_not_approved`, and the server records a pending request.
2. **What the user sees.** "This computer is not approved yet. Give this
   fingerprint to your administrator: `CW-K7QF2-…`", with a button that
   exports an approval request (a small JSON file: public key, declared
   protection, device name and OS, signed by the machine key). The same is
   available as root from the helper's command line, which is what an
   administrator standing at the machine should use.
3. **What the administrator sees.** `GET /admin/api/devices/pending` on the
   server the client reached (and the WebUI page built on it): fingerprint,
   declared protection, device name and OS, the **authenticated** subject
   and e-mail, first and last attempt, count.
4. **Identification.** The administrator compares the short fingerprint
   shown on the machine with the pending entry or the request file, through
   a channel the requester does not control (in person, a call to a known
   number). The device name is chosen by the requester and proves nothing;
   the subject is authenticated; the fingerprint is the identity.
5. **Approval.** On the administrator's workstation, `claimward-devices approve`
   takes the pending entry (fetched from the admin API) or the request file,
   shows the fingerprint again, appends the entry, increments `version`,
   signs. The subject comes from the pending entry (authenticated, 5.3); on
   the file path it must be given with `--subject` (7.7). The administrator deploys the file to both servers.
6. **Effect.** Each server picks up the new list within
   `DEVICE_LIST_REFRESH` (default 60 s). The helper retries a
   `device_not_approved` enrollment with back-off (1 min to 10 min) while
   the user leaves the connection requested, so approval needs no action
   from the user.
7. **Revocation.** `claimward-devices revoke <fingerprint> --reason …` moves
   the entry to `revoked`, increments `version`, signs; deploy. See 7.1.

Pending requests are bounded because they are attacker-reachable memory:
only an authenticated, registered tenant member can create one; at most
`MAX_DEVICES_PER_SUBJECT` per subject and `DEVICE_PENDING_MAX` (default 256)
in total, beyond which the answer is `429 too_many_pending` and nothing is
stored; entries expire after 7 days and vanish at restart (the next attempt
recreates them). Device name and OS are stored length-capped and must be
escaped by the WebUI: they are attacker-chosen text shown to an
administrator.

## 6. Point 3 — where the approved list lives

### 6.1 Options

**A. One list, signed offline by the administrator, copied to each server.**
**B. Per-server approval**: each server keeps its own approved set, changed
through its admin API.

| Criterion | A. Signed file | B. Per-server approval |
|---|---|---|
| Fits `pledge("stdio rpath inet dns")` | Yes: one more read-only `unveil` | No: needs `wpath cpath` and a writable directory, or approvals are lost at every restart (state is memory-only) |
| Approvals per machine | One | Two, on two admin interfaces |
| Servers agree | By construction (same file, `version` visible on both) | Nothing enforces it; drift shows up as "works on A, refused after failover to B" |
| Revocation | One signed file, two copies; a missed copy is visible as a lower `version` | Two actions; a forgotten one leaves a silent hole |
| Compromise of a server or of `admin-token` | Cannot approve anything (A7) | Approves machines on that server |
| Compromise of the path that copies the file | Replay of an old list only (6.4) | n/a |
| Audit | The list history is the audit trail; it can live in a repository | Two logs to merge |
| Works with a server down | Yes; it reads the current file when it returns | The approval must be redone when it returns |
| Cost | A signing key to keep, a signing tool, a deployment step, a list that expires | Persistent storage and its privilege on an exposed daemon |

### 6.2 Recommendation: A

The independence of the two servers is the reason. With no channel between
them, the only way two servers hold the same decision is that the decision
is an object produced once, elsewhere, and verifiable by each. A signed file
is that object. It also keeps the exposed daemon read-only, keeps the
approval authority off the Internet-facing hosts, and makes failover safe by
construction. Option B is rejected: it widens the pledge of a daemon whose
hardening is a feature of the project, doubles every administrative act, and
its failure mode (drift) is silent until the day of a failover.

Prior art in this code base: the registered-key list of `go-authn/wireguard`
(v0.1.3, `list.go`), consumed by `internal/peers/peers.go`: a typed JWT, a
`version` that only increases, an expiry, and "no list rather than a stale
one".

### 6.3 Data model

File: a compact JWS, `typ` `claimward-devices+jwt`, `alg` `EdDSA`
(Ed25519). Payload:

```json
{
  "iss": "claimward-devices",
  "aud": "vpn.example.org",
  "iat": 1797250000,
  "exp": 1799842000,
  "version": 42,
  "devices": [
    {
      "key": {"kty": "EC", "crv": "P-256", "x": "…", "y": "…"},
      "label": "LAB-0142 (room 214)",
      "protection": "secure-enclave",
      "subjects": ["https://idp.example.org#3f1c…"],
      "approved_at": 1797250000,
      "approved_by": "alice",
      "exp": 0
    }
  ],
  "revoked": [
    {"fingerprint": "…64 hex…", "revoked_at": 1797260000, "reason": "lost"}
  ]
}
```

- `aud` names the deployment and is the same on both servers
  (`DEVICE_LIST_AUDIENCE`); a list signed for another deployment with the
  same key is refused.
- `version` is a counter incremented on every change.
- `subjects`: empty means any identity the server admits; otherwise only
  those (7.7). The format is the server's subject, `issuer#sub`.
- per-entry `exp`: 0 for none; otherwise the machine stops being approved at
  that time (loan machines, contractors).
- `revoked` keeps tombstones so that a revoked machine gets
  `device_revoked`, is not re-listed as pending, and cannot be re-added by
  mistake (`approve` refuses a tombstoned fingerprint without `--reinstate`).
- Verification keys: `DEVICE_LIST_KEYS_FILE`, one or more Ed25519 public
  keys. It is not secret but it is the root of trust: owned by root, not
  writable by the server's user, checked with the same ownership and mode
  rules as the credentials directory. It is re-read at every
  `DEVICE_LIST_REFRESH` (6.6.12).
- List header: `typ` and `alg` only (4.2, encodings); no `kid`. The verifier
  tries each key of the keys file.
- `version` is an integer in `[0, 2^53-1]` (so a Go `uint64` and any
  JS/JCS tool agree); `iat` and `exp` are integers too. Further bounds in
  6.6.11.

Parser bounds, all refusals: file over 1 MiB; more than 10 000 devices or
10 000 tombstones; unknown fields; duplicate key; a key present in both
`devices` and `revoked`; `label` over 128 bytes; point not on the curve. The
parser gets a fuzz target and a bomb test under a memory limit, as
`PROVIDERS_FILE` has (#91).

### 6.4 Freshness, rollback, expiry

- A server keeps the highest `version` it has accepted and refuses a lower
  one, as `go-authn/wireguard` gateways do.
- That memory does not survive a restart, and the server cannot write.
  Therefore `DEVICE_LIST_MIN_VERSION`, a start-time setting: the server
  refuses any list below it. The deployment step for a **revocation** copies
  the list and raises this floor; the signing tool prints the value.
- Without the floor, A8 needs both write access to the file on the server
  and a restart, and gains at most the remaining validity of an older list.
- `exp` bounds that and bounds a server that stopped receiving updates.
  Recommended validity: **30 days**, re-signed by hand by
  `claimward-devices sign` on the administrator's side (6.6.9). An expired or
  missing list is **fail closed**: `503 device_list_unavailable` for new
  enrollments. The admin overview and the log warn from 7 days before
  expiry. Tunnels are cut by expiry at their next heartbeat (`404
  not_enrolled`, 6.6.3), which overrides the lease-only behaviour of
  `internal/peers`.

The validity period is the price of offline signing: a long one weakens
rollback protection, a short one turns a forgotten signature into an outage
of both servers at once. It is an open question (section 10).

### 6.5 Reading the file on OpenBSD

The child adds the list and the keys file to its `unveil` set, read-only,
and re-reads the list and the keys file every `DEVICE_LIST_REFRESH`. No new
pledge promise.
Nothing in the server re-reads a file after start today (`TENANTS_FILE` is
loaded once, `main.go:174`), so this is new behaviour to test **on
OpenBSD**: whether a file replaced by `rename(2)` is still readable through
a file-level `unveil` is not established here. If it is not, the server
unveils a dedicated directory instead and the deployment renames within it.

### 6.6 Reload, ordering and heartbeat rules (added after review)

These rules are normative and override anything else in this document, above
or below, that reads otherwise (including sections 7 and 10b).

1. **Failed reload keeps the last good list.** A reload that finds the file
   unreadable, truncated, badly signed, for another `aud`, below the floor or
   below the held `version` is logged and **ignored**: the server keeps the
   last accepted list until that list's own `exp`, and sweeps only when a list
   is accepted. A deployment copies atomically (write a temporary name in the
   same directory, then `rename(2)`).
2. **Equal version.** A list is accepted if `(version, iat)` is greater than
   or equal to the held pair in lexicographic order; a list with the same
   `version` and a later `iat` is a renewal (`sign` without entry changes).
   Two lists with the same `version` must carry the same entries; `sign`
   refuses to keep a version when entries differ.
3. **Heartbeat re-checks the machine.** The wire is unchanged (no proof), but
   the server, on heartbeat, looks up `Peer.Machine` in the current list and
   answers `404 not_enrolled` (and removes the peer) when the machine is no
   longer approved for that subject, the entry's `exp` has passed, or the
   list is expired or absent. This is a map lookup. A peer's lease is capped
   at the entry's `exp`, as `api.go:107-108` does for the registered-key list.
   In `required` mode a heartbeat for a peer with an empty `Machine` (enrolled
   before approval was switched on) also gets `404 not_enrolled`.
   In `report` mode nothing is removed or refused.
4. **Own sweep.** The sweep on an accepted list is the server's own, over
   **every** peer that has a `Machine` (not `Reconcile`, which only judges the
   registered-key provider's peers). It removes nothing in `report` mode.
   Peers enrolled before approval was switched on have no `Machine` and are
   judged by the next heartbeat re-enrollment, not swept.
5. **Enrollment race.** The list is read once per enrollment as an immutable
   snapshot, and the device decision is re-checked against the *current*
   snapshot **inside** the store lock, just before the peer is stored, as the
   per-subject cap is. `MAX_PEERS_PER_MACHINE` is counted inside the lock too.
6. **Version floor.** It is set to the new `version` on **every** deployment
   that removes or narrows access (revocation, narrowed `subjects`, shorter
   entry `exp`, changed `protection`); `sign` prints it and the entry-level
   change that requires it. Order: copy the list first, then raise the floor
   and restart (a floor above the file's version makes the server fail
   closed). The OpenBSD parent removes the peers it added on restart, so a
   floor raise ends the tunnels of that server; deploy to one server at a
   time. If the floor is above the file's `version` the server starts and
   answers `503 device_list_unavailable` for new enrollments.
7. **Pending store.** Full means `429 too_many_pending`; the oldest entry
   older than 1 hour is evicted first to make room. The per-machine cap
   answers `429 too_many_devices`, which is not transient: the helper must
   not back off on it as for `too_many_pending`.
8. **`report` mode** with a missing or stale nonce does not answer `401`: it
   verifies the proof without nonce enforcement, logs the outcome, and never
   refuses. A client whose proof was refused in `required` mode with
   `device_proof_required` re-reads discovery before giving up.
9. **Signing is manual.** The administrator re-signs by hand (a reminder
   from the server's log 7 days before expiry); a scheduled job would need
   an unattended key and is out of scope. One missed signature fails both
   servers closed: this is the accepted price of decision 3.
10. **Request file** (section 5, step 2): JSON `{"v":1,"key":<jwk>,
    "prot":"…","name":"…","os":"…","sig":"…"}`. `sig` is base64url (no
    padding) of the 64-byte `r||s` ECDSA P-256/SHA-256 signature, by the
    machine key, over the RFC 8785 (JCS) canonical form of the object
    **without** the `sig` member. `revoke` accepts the short
    form (with or without dashes) or the 64-hex fingerprint. The file parser
    in `approve` caps the file at 8 KiB, `name` at 128 bytes and `os` at 64
    bytes (the stored copies are capped in section 5), and refuses unknown
    members. The file carries no subject: see 7.7.
11. **List bounds.** A list is refused when `exp - iat` exceeds 31 days (30
    days of validity plus a day of slack), when `exp` is not after `iat`, when
    `iat` is more than 60 s in the future, or when `exp` has passed. Its
    `version` must be an integer in `[0, 2^53-1]`. There is deliberately no
    bound on the size of a version jump: any such bound would eventually
    refuse a legitimate list after enough approvals following a restart or a
    key change (the floor stays at 0 unless a narrowing raises it). A stolen
    key is covered instead by the `exp - iat` cap above, which limits how long
    a planted list lives, and by the key revocation of 6.6.12, which drops it
    and forgets its `version`. These bounds apply to the held list as well as
    to a reloaded one.
12. **The keys file is re-read at every refresh**, with the same ownership
    check. When the key set changes, the held list is re-verified against it:
    a list no longer verified by any key is dropped at once (fail closed,
    `503 device_list_unavailable`, sweep as for an expired list) and the held
    `(version, iat)` is reset to nothing, so only the floor remains. This is
    how a signing key is revoked without a restart: remove it from the keys
    file, and the list it signed (including one with an absurd `version`) is
    gone; the administrator then signs a new list with a good key. An
    unreadable keys file keeps the previous key set and is logged.

## 7. Point 4 — life cycle

### 7.1 Revocation latency

`latency = time to sign and copy + DEVICE_LIST_REFRESH (≤ 60 s)`.

`store.Peer` gains `Machine` (the fingerprint). When a new list is accepted
the server runs its own sweep (6.6.4; not `Reconcile`, `api.go:117-143`, which judges only
the registered-key provider's peers): every peer whose machine is no longer
approved, or no longer approved for its subject, is removed from `wg0` and
from the firewall **immediately**, not at lease end. Its next heartbeat gets
`404 not_enrolled`, the helper re-enrolls, gets `403 device_revoked` and
takes the tunnel down. The gRPC `Watch` re-authorisation (every 15 s) checks
the same thing.

A server the new list did not reach keeps admitting the machine until the
list it holds expires. The two servers' `version` values are shown in the
admin overview; comparing them is the operator's check that a revocation
landed on both.

### 7.2 Replay

Covered in 4.3. Replaying the **list** is covered in 6.4.

### 7.3 Rotation

- **Machine key**: a new key is a new fingerprint and needs a new approval;
  there is no continuity mechanism, on purpose. `helper machine rotate`
  requires local administrator consent, like server approval.
- **Administrator signing key**: the keys file holds several keys and is
  re-read at each refresh (6.6.12). Routine rotation: add the new key on both
  servers, sign with it, deploy, then remove the old one (removing it first
  would drop the held list). A **compromised** key: remove it from the keys
  file of both servers first; within one refresh each server drops the list
  that key signed and forgets its `version`, then sign and deploy a new list
  with another key. Between the two the servers fail closed for new
  enrollments (the accepted price), and the bounds of 6.6.11 limit what the
  stolen key could have planted (validity at most 31 days). Review the list history afterwards. A restart
  and a floor raise remain available but are not needed.
- **WireGuard key**: unchanged, free to rotate; each enrollment binds the
  current one.

### 7.4 Reinstall

The key is a created key, not one re-derived from the TPM's primary seed,
and its wrapped blob (Linux), provider entry (Windows) or keychain item
(macOS) is lost with the system. A reinstalled machine is therefore a new
machine and must be approved again; the administrator revokes the old entry.
The alternative (a primary key re-derived from a fixed template, which
survives reinstall [TPM-P1 §23.7]) was considered and rejected: a reinstall
is exactly when the machine may have changed hands.

### 7.5 Lost or stolen machine

Revoke the entry (7.1) and, independently, end the user's sessions at the
identity provider. Until both servers hold the new list, the thief still
needs a valid OIDC login. Disk encryption is outside this design but is what
protects a powered-off machine's cached session.

### 7.6 The WireGuard key remains copyable — recommended companion change

Finding, **inferred from the documentation and `pkg/hproto`, not
reproduced**; severity **high for this feature's goal**. The proof binds the
*enrollment* to the machine. The data plane is bound to the WireGuard
private key, which the app generates and stores in the user's secret store.
A3 can copy it after a legitimate enrollment and bring up the tunnel on
another computer, while the approved machine keeps the lease alive.

Recommendation: when a server requires approval, the **helper generates the
WireGuard key pair** and keeps the private key in root memory (optionally
sealed to a root-only file), never returning it to the app. `ConnectSpec`
then carries no private key for such servers. This is a client-only change
and is part of the plan (C7); without it the feature stops a credential
thief (A1, A2) but not malware on an approved machine.

### 7.7 An approved machine used by another identity

Recommendation: **bind by default, shared by exception.**
`claimward-devices approve` writes the requesting subject into `subjects`;
`--any-user` leaves it empty for shared machines (teaching rooms,
instrument PCs). Where the subject comes from is unambiguous: from a
**pending entry** fetched from the admin API it is the authenticated
`issuer#sub` the server recorded (5.3); from a **request file** (6.6.10),
which carries no subject, `approve` refuses unless `--subject issuer#sub` or
`--any-user` is given explicitly, and never defaults to an empty list. The
file format does not change. `approve` shows the subject next to the
fingerprint before signing. A bound machine presented by another identity gets
`403 device_not_for_identity`. Reason: an unbound list turns every approved
machine into a place from which any stolen credential works, which is A1
with one extra step. The existing rules still apply on top: a WireGuard key
belongs to one identity (`409 key_taken`) and the per-subject cap holds. A
new cap, `MAX_PEERS_PER_MACHINE` (default 5), bounds what one machine key
can enroll.

## 8. Point 5 (part 2) — wire, configuration, compatibility

### 8.1 Server settings

| Setting | Default | Meaning |
|---|---|---|
| `DEVICE_APPROVAL` | `off` | `off`: today's behaviour, the proof header is ignored. `report`: proofs are verified and logged, pending requests are recorded, **nobody is refused**. `required`: enforcement. |
| `DEVICE_APPROVAL_ORIGIN` | — | This server's `https://host[:port]`, for `htu`. Required unless `off`. |
| `DEVICE_LIST_FILE` | — | The signed list. Required unless `off`. |
| `DEVICE_LIST_KEYS_FILE` | — | Verification keys. Required unless `off`. |
| `DEVICE_LIST_AUDIENCE` | — | Expected `aud`. Required unless `off`. |
| `DEVICE_LIST_MIN_VERSION` | `0` | Version floor. |
| `DEVICE_LIST_REFRESH` | `60s` | Re-read interval, `1s` to `60s` (it bounds the revocation latency of 7.1). |
| `DEVICE_PENDING_MAX` | `256` | Pending requests kept. |
| `MAX_PEERS_PER_MACHINE` | `5` | Peers per machine key. |

An unknown value, or a required setting missing, refuses to start, like
every other setting. `report` exists for the roll-out: it collects every
fingerprint in use before anything is refused.

### 8.2 Enrollment order

`decode → key → registered() → tenant` as today, then: proof present and
valid → list available → machine approved, not revoked, right protection,
right subject → per-machine cap → the existing lock, `key_taken`, cap,
allocation. The device checks come **after** identity and tenant, so only
an identity the server already admits can cost it a signature verification
or a pending slot, and **before** allocation.

### 8.3 New errors (`ErrorResponse`, unchanged shape)

| Status | Code | When | Helper behaviour |
|---|---|---|---|
| 401 | `use_device_nonce` | nonce missing or stale; `Claimward-Device-Nonce` set | retry once at once |
| 403 | `device_proof_required` | approval required, no proof header | tunnel down; "this server requires a newer client" on an old client, since old helpers already stop on `403` |
| 403 | `invalid_device_proof` | malformed, bad signature, wrong `htu`/`htm`/`wg`/`ath`/`iat` | tunnel down |
| 403 | `device_not_approved` | key unknown; pending recorded | show fingerprint, retry with back-off |
| 403 | `device_revoked` | key tombstoned | tunnel down, no retry |
| 403 | `device_not_for_identity` | entry bound to other subjects | tunnel down |
| 403 | `device_protection_mismatch` | `prot` differs from the entry | tunnel down |
| 429 | `too_many_pending` | pending store full | back-off |
| 429 | `too_many_devices` | `MAX_PEERS_PER_MACHINE` reached (not transient) | tunnel down, no back-off |
| 503 | `device_list_unavailable` | list missing, invalid or expired | retry, fail over to the other server |

Implementation notes (S3, no change of the wire format above):

- `too_many_devices` is the one code for both caps (`MAX_DEVICES_PER_SUBJECT`
  and `MAX_PEERS_PER_MACHINE`).
- `Claimward-Device-Nonce` is sent on a `200` enroll or heartbeat and on the
  `401 use_device_nonce`, when the mode is not `off`.
- In `required` mode a heartbeat for a peer with no machine key (enrolled
  before approval was on) is removed and answers `404 not_enrolled`; so is a
  peer whose machine is no longer approved. The sweep on list reload runs only
  while the list is current; otherwise the heartbeat decides.
- The pending store is keyed by (fingerprint, subject) and holds at most
  `DEVICE_PENDING_MAX` entries; entries older than 1 h are evicted when full.
- Nonce bootstrap: a client with no nonce yet signs a proof with no `nonce`
  claim (or an empty one); the server answers it `401 use_device_nonce` with a
  fresh `Claimward-Device-Nonce` before judging anything else, and the client
  retries once with it. In `report` mode such a proof is logged ("would refuse
  use_device_nonce"), the peer is admitted and no machine is recorded.
- In `report` mode `Peer.Machine` is set whenever a proof verified, and the
  fingerprint is collected as pending even while no list is in force or the
  pending store is full.
- `SweepDevices` judges every peer on one snapshot; the heartbeat judges again,
  under the lock, the peer stored at that moment. A narrowed protection class
  removes the peer at both (6.6.3 and 6.6.6 agree: `Peer.Prot` is compared).
- The gRPC `Watch` applies the same machine check as the heartbeat, at its
  start and at every recheck: a peer whose machine is no longer approved gets
  `PermissionDenied`.
- An approved entry past its `exp` is answered `device_not_approved` and is
  recorded as pending.
- `devices.HolderConfig.OnAccept` runs after an accepted list reload (the sweep).

`device_proof_required` is `403`, not `401`, on purpose: current helpers
retry on `401` and stop on `403`; an old client must stop with a message,
not loop. New helpers must branch on the code before the status, because
`use_device_nonce` is a `401` they must not treat as an expired token.

Heartbeat is unchanged on the wire: it carries no proof. A revoked machine's
peer is already gone and the existing `404 not_enrolled` path leads the
helper to a re-enrollment that is refused (7.1).

### 8.4 Discovery

The discovery document gains an optional member,
`"device_approval": {"mode": "required", "alg": ["ES256"]}`. Clients decode
discovery leniently and only check the version (`pkg/discovery`,
`discovery.go:79`), so no version bump. The helper uses it to create the
machine key only when a server asks for it and to **send the proof only to
servers that ask**: the machine public key is a stable identifier and should
not be handed to servers that have no use for it. The field is advisory;
enforcement is the server's. It is not part of the helper's discovery
identity, so turning approval on does not make users re-approve the server.

### 8.5 Admin API (bearer `admin-token`, as today)

- `GET /admin/api/devices` — list status (`version`, `iat`, `exp`, counts,
  load error if any) and entries.
- `GET /admin/api/devices/pending` — pending requests.
- `DELETE /admin/api/devices/pending/{fingerprint}` — discard one.

There is deliberately **no approve endpoint**: the server holds no signing
key (A7).

### 8.6 Compatibility matrix

| Client | Server `off` | Server `report` | Server `required` |
|---|---|---|---|
| Old (no proof) | works | works, logged as "no proof" | `403 device_proof_required` |
| New | works (proof not sent: discovery does not ask) | works, pending recorded | works if approved |
| New, against an old server | works (header never sent; ignored if it were) | — | — |

The wire constants live in `claimward-vpn-client/pkg/protocol`, which the
server imports (pinned at v0.9.0 today): the client release that adds them
comes first.

## 9. Implementation plan

Client (`claimward/claimward-vpn-client`):

- **C1** `pkg/protocol`: header names, error codes, discovery member.
  Release.
- **C2** `pkg/deviceproof`: build and verify the proof, fingerprint, short
  form; fuzz target. Shared with the server. `pkg/machinekey`: interface and
  the software backend.
- **C3** macOS Secure Enclave backend. Starts with the spike of 3.1/3.2.
- **C4** Windows Platform Crypto Provider backend.
- **C5** Linux TPM 2.0 backend.
- **C6** Helper: nonce retry, new error handling and back-off, `machine`
  action and command line, request export; app: the "awaiting approval"
  screen.
- **C7** Helper-generated WireGuard key for approval-requiring servers
  (7.6).
- **C8** Documentation (`claimward/docs`), README, landing page.

Server (`claimward/claimward-vpn-server`):

- **S1** `internal/devices`: list format, verification, bounds; fuzz and
  bomb tests. `cmd/claimward-devices`: `approve`, `revoke`, `sign`, `show`,
  `keygen`.
- **S2** Settings, `unveil`, periodic reload, version floor, fail-closed
  status; OpenBSD test of 6.5.
- **S3** Enrollment: nonce, proof verification (from C2), approval checks,
  pending store, `store.Peer.Machine`, sweep on reload, `report` mode.
  Needs C1 and C2 released.
- **S4** Admin API and WebUI page.
- **S5** Documentation (operations, protocol reference including the
  `429 too_many_devices` row the error table lacks today), README, landing
  page.

Order: C1, C2 → S1, S2 → S3 → S4; C3-C6 in parallel with S1-S3; deployment
goes `off` → `report` → `required`.

## 10. Open questions for the project owner

1. **No TPM / no Secure Enclave**: refuse, or the double opt-in of 3.3?
2. **Binding**: bound to the requesting identity by default (7.7), or
   machine-only?
3. **List validity**: 30 days with scheduled re-signing, or another value?
   Who re-signs, and from where?
4. **Signing key custody**: a file on the administrator's workstation, or a
   hardware token? One administrator or several keys?
5. **Distribution** to the two servers: by hand, or the existing
   configuration management? Is raising `DEVICE_LIST_MIN_VERSION` on
   revocation acceptable as a deployment step?
6. **Helper-held WireGuard key** (7.6): in the first release, or later?
7. **One machine key per machine, or one per server group?** Per group
   avoids one identifier across unrelated deployments, and needs the group
   identity from the failover work.
8. **Proof on heartbeat** as well? Not needed for revocation (7.1); it would
   only stop a lease being extended from elsewhere with a stolen bearer
   token.

## 10b. Decisions (project owner, delegated, 2026-12-14)

The questions of section 10 are answered as follows; these decisions are
fixed for the implementation.

1. **No TPM / Secure Enclave**: refuse by default, double opt-in of 3.3 for a
   software key.
2. **Binding**: approval is bound to the requesting identity (7.7); `--any-user`
   is the exception.
3. **List validity**: 30 days, re-signed by the administrator before expiry.
   A list is versioned, expiring, JWS-signed; fail closed (6.4).
4. **Signing key**: ONE administrator, ONE Ed25519 key kept in a FILE on the
   administrator's workstation; the list is signed OFFLINE. A hardware token
   comes later and needs no format change (the keys file already takes
   several keys).
5. **Distribution**: the deploy chain copies the same signed list to each of
   the two independent servers. Any deployment that removes or narrows access
   (revocation, narrowed `subjects`, shorter entry `exp`, changed
   `protection`: 6.6.6, which governs) raises `DEVICE_LIST_MIN_VERSION`
   (start-time version floor) as a deployment step; the signing tool prints
   the value and the change that requires it.
6. **Helper-held WireGuard key** (7.6): not part of the server work; client C7.
7. **One machine key per machine** (not per server group).
8. **No proof on heartbeat.**
9. **`DEVICE_APPROVAL`** is `off | report | required`; default `off`, so
   today's behaviour is unchanged.
10. **Proof at enrollment only.**

Naming: the tool is `claimward-devices` with subcommands `keygen`, `sign`
(re-sign the current list with a new `iat`/`exp` and the same `version`
unless entries changed), `approve`, `revoke` and `show`.

### Changes after review 3

Wire and file formats seen by the macOS client are **unchanged**: no new
proof claim, header member or request-file field. Rules the client must
already satisfy, now stated exactly (a conforming client needs no change):

- `htu`: the server normalises both sides (4.2); no client change.
- JWK `x`/`y`: base64url, no padding, exactly 32 bytes (4.2); `ath`:
  base64url without padding.
- `typ`: exact, full value; proof header members `typ`, `alg`, `jwk` only.
- Request file: `name` at most 128 bytes, `os` at most 64, file at most
  8 KiB (6.6.10). It still carries no subject; `approve` takes `--subject`.

Server-side only: list bounds (31 days, `version` in `[0, 2^53-1]`, no jump
bound, 6.6.11), keys file
re-read (6.6.12), 6.6.6 floor rule restated in 10b.5.

## 11. What was verified and what was not

Nothing here was run. Every statement about current behaviour comes from
reading the cited source or documentation; every statement about the
proposed behaviour is a requirement. Explicitly **not established**, each
with the task that settles it: Secure Enclave access from a root daemon and
the P-256 restriction (C3 spike); `rename(2)` under a file-level `unveil`
(S2); nothing about Windows or Linux TPM libraries in Go was evaluated.

## 12. Bibliography (opened on 2026-12-14)

- [RFC9449] D. Fett et al., *OAuth 2.0 Demonstrating Proof of Possession
  (DPoP)*, RFC 9449, §4.2, §4.3, §8, §9, §11.1, §11.2.
  <https://www.rfc-editor.org/rfc/rfc9449>
- [RFC7515] M. Jones et al., *JSON Web Signature (JWS)*, RFC 7515, §4.1.9.
  <https://www.rfc-editor.org/rfc/rfc7515>
- [RFC7518] M. Jones, *JSON Web Algorithms (JWA)*, RFC 7518, §6.2.1.2.
  <https://www.rfc-editor.org/rfc/rfc7518>
- [RFC8785] A. Rundgren et al., *JSON Canonicalization Scheme (JCS)*,
  RFC 8785 (request-file signature, 6.6.10).
  <https://www.rfc-editor.org/rfc/rfc8785>
- [APPLE-SE] Apple, *Apple Platform Security — Secure Enclave*.
  <https://support.apple.com/guide/security/secure-enclave-sec59b0b31ff/web>
- [TPM-P1] Trusted Computing Group, *Trusted Platform Module Library,
  Part 1: Architecture*, Family "2.0", Level 00, Revision 01.83
  (January 25, 2024), §23.3.1, §23.6 (Table 23), §23.7, §25.1.5 (Table 25),
  §25.2.3.
- [MS-TPMKA] Microsoft, *TPM Key Attestation*.
  <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/tpm-key-attestation>
- `claimward/docs` `content/en/`: `architecture.md`, `components/server.md`,
  `components/client.md`, `components/helper.md`, `reference/protocol.md`,
  `operations.md`, `server-approval.md`.
- `go-authn/wireguard` v0.1.3, `list.go`; this repository,
  `internal/peers/peers.go`.

Requested but not readable: Apple Developer, *Protecting keys with the
Secure Enclave* (the page returned only its title). Not opened and not
relied upon: RFC 7638 (JWK thumbprint; the fingerprint is defined in 4.4
instead), `identity-providers.md`, `tenants.md`.
