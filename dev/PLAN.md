# csrf-sec - Project Plan

> The design, strategy, and decision record for `csrf-sec`. A living document: every design decision, idea, or open question about csrf-sec is written here or in [`ROADMAP.md`](./ROADMAP.md) before it is acted on.
>
> **Read order:** [`../REPS.md`](../REPS.md) &rarr; [`DIRECTIVES.md`](./DIRECTIVES.md) &rarr; **this file** &rarr; [`ROADMAP.md`](./ROADMAP.md).
>
> **Status:** `0.11.1`, release candidate: the full audit passed (D-087) and the design is checked against OWASP's CSRF guidance (D-089); `1.0.0` waits on the checklist in `ROADMAP.md`, the first real integration among it (D-090). The public surface is [`../docs/API.md`](../docs/API.md), compiled as a doctest; costs are in [`../docs/PERFORMANCE.md`](../docs/PERFORMANCE.md).

---

## Contents

1. [Purpose](#1-purpose)
2. [Where it sits](#2-where-it-sits)
3. [Scope](#3-scope)
4. [The three layers of defence](#4-the-three-layers-of-defence)
5. [Token design](#5-token-design)
6. [Keys and rotation](#6-keys-and-rotation)
7. [Verification and verdicts](#7-verification-and-verdicts)
8. [API shape](#8-api-shape)
9. [Threats](#9-threats)
10. [Architecture](#10-architecture)
11. [Performance, efficiency, and scale](#11-performance-efficiency-and-scale)
12. [Ecosystem and dependencies](#12-ecosystem-and-dependencies)
13. [Testing](#13-testing)
14. [Open decisions](#14-open-decisions)
15. [Ideas parking lot](#15-ideas-parking-lot)
16. [Decision log](#16-decision-log)

---

## 1. Purpose

A cross-site request forgery makes a victim's browser send a state-changing request (change email, transfer, delete, log in, log out) to a site where the victim is signed in, from a page the attacker controls. The browser attaches the victim's cookies, so the site sees a valid session.

csrf-sec answers one question for every state-changing request: **did this request come from our own page, for this session?** It answers with three independent checks (request origin policy, a signed session-bound token, and cookie guidance) so that one failing defence does not open the door.

Goals, in order: security, then performance, then efficiency, then simplicity of use. Security is never traded for the others.

- **Protocol-free.** Adapters (an HTTP service, web-net, any framework) hand it the facts it needs as plain values. Nothing in this crate parses HTTP.
- **Stateless by default.** Any node holding the key ring verifies any token. Nothing to store, replicate, or lose, and no shared bottleneck between nodes.
- **No allocation and no lock on the verify path.**
- **Cross-platform.** Linux, macOS, and Windows; a `no_std` core.

---

## 2. Where it sits

```
 request ─▶ a gateway ─▶ service gate block (authenticate ─▶ authorize)
                                  │
                                  ▼  state-changing route?
                         csrf-sec: policy check (origin facts) + token verify (session-bound)
                                  │ pass                      │ reject (reason + severity)
                                  ▼                           ▼
                               handler            403, generic message; event to sentinel/bouncer

 page render ─▶ csrf-sec: issue masked token ─▶ form field or meta tag
```

- **Called by:** web services (login, logout, every unsafe route), web-net's form layer, and any HTTP framework built on the stack.
- **Moved here from gate-net.** `gate-net/dev/PLAN.md` (anti-forgery primitive) and `WEB-STACK-DELIVERABLES.md` section 5 (CSRF token primitive from gate-net) planned it inside gate-net. It is its own crate now (D-001); the move is recorded in both places.

---

## 3. Scope

### 3.1 In scope

- Issuing and verifying signed, session-bound, per-response masked tokens.
- Optional scope binding (a token valid for one action only).
- The request origin policy over Fetch Metadata, `Origin`, and `Referer`, supplied by the adapter as plain values.
- Modes combining the policy and the token.
- A key ring with rotation that logs nobody out.
- One-time tokens for high-value actions through an optional store seam.
- Rejection reasons with severity hints for logging and scoring.
- Cookie guidance (documented, enforced by cookie-net).

### 3.2 Out of scope, and where it goes

| Not here | Where |
|---|---|
| HTTP parsing, header extraction | the adapter (`http-net`, web-net, the framework) |
| sessions, session ids, the stale-session window | gate-net and the application's gates |
| setting cookies, `SameSite`, the `__Host-` prefix | cookie-net (guidance documented here) |
| cross-site scripting | output encoding and the content security policy (shield-sec, web-net); script on the page can read any token, so XSS defeats every CSRF defence |
| clickjacking | frame options and CSP `frame-ancestors` |
| key custody | the application or key-vault, outside this crate (D-083) |

---

## 4. The three layers of defence

### 4.1 Layer 1: request origin policy (no token needed)

Browsers send `Sec-Fetch-Site` (`same-origin`, `same-site`, `cross-site`, `none`) and `Origin` on unsafe requests. Neither can be set by script on an attacker's page (they are forbidden request headers). The adapter passes them as plain values in `RequestFacts`.

```
 unsafe method (POST, PUT, PATCH, DELETE, anything not GET/HEAD/OPTIONS)?
   no  ─▶ policy passes (safe methods must never change state; documented and tested)
   yes ─▶ Sec-Fetch-Site present?
            same-origin                 ─▶ pass
            same-site                   ─▶ pass only if the policy allows sibling subdomains
            none                        ─▶ pass (typed URL, bookmark: no attacker page involved)
            cross-site                  ─▶ refuse, unless the origin is on the allowlist
          absent (older browser or non-browser client) ─▶ Origin present?
            matches an allowed origin   ─▶ pass
            "null", malformed, mismatch ─▶ refuse
            absent ─▶ Referer present?
                       its origin matches ─▶ pass
                       null, malformed, mismatch ─▶ refuse (D-018, D-069)
                       absent ─▶ NoFacts: decided by the token alone (layer 2)
```

### 4.2 Layer 2: signed, session-bound token

The token proves the request was built from a page we rendered for this session. Design in section 5.

### 4.3 Layer 3: cookie guidance

`SameSite=Lax` (or `Strict`) and the `__Host-` prefix on the session cookie, enforced by cookie-net and documented here. Defence in depth: modern browsers already block most cross-site cookie sending under `Lax`.

### 4.4 Modes

| Mode | Unsafe request passes when | Use |
|---|---|---|
| `Strict` (default) | layer 1 passes **and** layer 2 passes | browsers, the normal case |
| `TokenOnly` | layer 2 passes | clients that send no browser headers (some native apps) |
| `PolicyOnly` | layer 1 passes and `Sec-Fetch-Site` was present | API endpoints called only from modern browsers with no forms; never the default |

---

## 5. Token design

### 5.1 Per-session tokens, masked per response

One token per session (re-issued at login, so a pre-login token cannot be reused after login), shown differently on every response by masking. This keeps multi-tab browsing and the back button working, unlike one-time tokens, while defeating BREACH.

One-time tokens (consumed on use) are available for high-value actions through the optional store seam (5.5).

### 5.2 Raw token (22 bytes)

| Field | Bytes | Meaning |
|---|---|---|
| version | 1 | format version (1) |
| key id | 1 | which key in the ring signed it |
| issued at | 4 | UTC seconds since 2020-01-01 (good until 2156) |
| tag | 16 | keyed BLAKE3 over the fields below, truncated to 128 bits |

MAC input (nothing secret appears in the token itself), little-endian integers, lengths as LEB128 varints (D-008):

```
 version | key id | issued at | varint(len session) | varint(len scope) | session id | scope (empty if none)
```

The tag is the first 16 bytes of keyed BLAKE3 under a **subkey** derived from the application key, the key id, and a label per token kind (D-009). Domain separation lives in the key, not in a text prefix of every MAC input, so a 43-character session id with no scope fits in one 64-byte BLAKE3 block.

The session id is inside the MAC, not inside the token: the token reveals nothing about the session.

### 5.3 Masked form (what is sent to the browser)

```
 pad    = 22 fresh random bytes (per response)
 masked = pad || (raw XOR pad)                       44 bytes
 text   = base64url without padding                  59 characters
```

Every page shows a different string for the same token, so a compression side channel cannot recover it. The pad travels with the token, so it is not secret once sent; what matters is that an attacker cannot **predict** it before the response is built (a predictable pad turns the second half of the text back into a fixed string that BREACH can recover). Pads therefore come from a cryptographically secure generator.

### 5.4 Scope (optional)

A token can be issued for one action (`"POST /account/email"`). It then passes only for that action. Use for high-value forms; the default per-session token has no scope.

### 5.5 Stateful mode (optional seam)

One-time tokens for high-value actions (D-011, D-035). A one-time token is a signed token with a 128-bit random nonce inside the MAC (raw 38 bytes, text 102 characters, version 2, its own subkey label). The MAC already proves the token was issued by this key ring, so a `NonceStore` records only **used** nonces: issuing never touches it; verify checks the MAC, lifetime, and scope **first**, and only then asks the store to record the nonce atomically (set-if-absent), passing only on first use. Forged requests never reach the store, so they cannot burn a user's token or put load on a shared store. A store that cannot answer fails closed. Default: none (stateless). `MemoryStore` (sharded, bounded, refusing tokens older than itself so a restart cannot replay) serves single nodes and tests; a cluster implements the trait over its session store.

---

## 6. Keys and rotation

- Keys are 32 bytes. The recommended source is a master secret held in key-vault, with the CSRF key derived by HKDF (`info = "csrf-sec v1"`, crypt-io), so CSRF never shares a key with anything else.
- **Persist the key or derive it from a persisted master.** Random keys created at boot make every open form fail after a restart.
- The ring holds up to 16 keys in three roles (D-017): one **signing** key; **accepted** keys (verify only, no end: a new key staged on every node before any node signs with it); and **retired** keys (verify only, until their retire time). Rotation adds a new signing key; old tokens keep verifying until the token lifetime passes, so nobody is logged out or loses a form.
- In a cluster, rotation is two steps: deploy the new key as accepted everywhere, then promote it to signing. No node ever receives a token signed with a key it does not know.
- The application key is never used as a MAC key and is not kept: subkeys are derived at construction and wiped on drop (D-009). Keys whose bytes are all equal are refused (D-024).
- Key ids are 1 byte; a retired id is never reused while tokens signed by it can still be presented.
- The library holds no mutable state: rotation builds a new `Csrf` value (`csrf.rotated(new_key)`), and the application swaps it. The verify path therefore takes no lock and touches no shared counter.

---

## 7. Verification and verdicts

### 7.1 Order

```
 1 empty token?                                ─▶ Missing
   empty session id?                           ─▶ Unverifiable
 2 length exactly 59 (or 102 one-time)?        (before any decoding: T11) no ─▶ Malformed
 3 decode base64url (constant time, canonical) no ─▶ Malformed
 4 unmask; version known?                      no ─▶ Malformed
 5 key id in the ring (and not retired)?       no ─▶ UnknownKey
 6 MAC verifies (constant time)?               no ─▶ unscoped token on a scoped binding? WrongScope
                                                     issued for the previous session?    StaleSession
                                                     otherwise                           BadMac
 7 issued at within the window?                late ─▶ Expired, early ─▶ NotYetValid
 8 one-time binding: store.consume             used ─▶ AlreadyUsed, quota ─▶ TooManyUses, error ─▶ StoreUnavailable
 9 pass (signed by a retired key: Verified::retired_key())
```

(This is the shipped order; the scope check moved inside the MAC, D-012.)

The MAC is checked before expiry and scope so the reason is accurate: an expired real token (a glitch) and a forged token (an attack) are told apart, which severity scoring needs. The work is fixed and bounded either way.

A session mismatch shows up as `BadMac`, because the session id is inside the MAC. To separate "stale token after re-login" (benign) from forgery, the verifier optionally accepts the **previous** session id (the gates keep it for a short window after login) and reports `StaleSession` when that one matches.

### 7.2 Reasons and severity

| Reason | Most likely | Severity hint |
|---|---|---|
| `Missing` | a client bug or a forged form without a token | 5 |
| `Malformed` | tampering or truncation | 10 |
| `UnknownKey` | a very old token, or tampering | 5 |
| `BadMac` | forgery | 40 |
| `StaleSession` | the user signed in again in another tab | 1 |
| `Expired` | an old tab | 1 |
| `WrongScope` | an unscoped token presented to a scoped action (D-012) | 20 |
| `CrossSite` | layer 1: a cross-site unsafe request | 30 |
| `OriginMismatch` | layer 1: a foreign origin | 30 |
| `NotYetValid` | a node clock ahead by more than the skew (D-012) | 5 |
| `Unverifiable` | the check cannot run: no session id, or no Fetch Metadata in `PolicyOnly` (D-012) | 5 |
| `AlreadyUsed` | a one-time token presented twice (D-012) | 20 |
| `StoreUnavailable` | the one-time store could not answer (D-012) | 5 |
| `TooManyUses` | a session over its one-time store quota (D-079) | 10 |

The reason is for logs and scoring only. Clients receive a generic refusal. `RetiredKey` is not a rejection: a token signed by a retired key passes and reports it through `Verified::retired_key()`.

`WrongScope` is reported when a token issued without a scope is presented to a scoped binding (found by a second MAC over the empty scope, only on the failure path). A token issued for a **different** scope fails as `BadMac`: its scope is inside the MAC and cannot be recovered, so it is indistinguishable from a forgery (D-012).

### 7.3 Validity window

Expired when `now > issued_at + lifetime`; not yet valid when `issued_at > now + skew`; both boundaries are inclusive of the valid side. `issue` refuses to mint a token when the clock is outside 2020-01-01 to 2156-02-07 (D-023).

---

## 8. API shape

The locked surface is [`docs/API.md`](../docs/API.md). This section is the original sketch; where they differ, `docs/API.md` and the decision log win (D-015, D-016).

### 8.1 Tier 1 (covers most uses, no configuration)

```rust
use csrf_sec::Csrf;

let csrf = Csrf::new(key)?;                              // key: [u8; 32]

// Rendering a form:
let token = csrf.issue(session_id);                      // 59 chars, different every call

// Handling the POST:
csrf.verify(session_id, submitted_token)?;               // Ok or Err(Rejected { reason })

// With the browser's request facts as well (recommended):
csrf.check(&facts, session_id, submitted_token)?;        // layer 1 + layer 2
```

### 8.2 Tier 2 (builder)

```rust
let csrf = Csrf::builder()
    .key(KeyId(3), key)
    .retired(KeyId(2), old_key, retire_at)
    .lifetime(Duration::from_secs(12 * 3600))
    .skew(Duration::from_secs(60))
    .mode(Mode::Strict)
    .allow_origin("https://example.com")
    .allow_same_site(false)
    .build()?;

let token = csrf.issue_scoped(session_id, Scope::action("POST /account/email"));
```

### 8.3 Tier 3 (no allocation, `no_std`)

```rust
let token = csrf.issue_at(&binding, now, &mut pads)?;    // Token: 59 characters, inline, no allocation
let verdict: Verdict = csrf.verify_at(&binding, token.as_bytes(), now);
let verdict: Verdict = csrf.check_at(&facts, &binding, submitted, now);
```

(The shipped shape; the sketch with `issue_into` and `Scope::NONE` was replaced by `Binding` and an inline `Token`.)

`RequestFacts` is a plain value the adapter fills: the method, `Sec-Fetch-Site`, `Origin`, `Referer`, and the request's own origin. `Sec-Fetch-Mode` was dropped (D-084).

All public enums and structs that may grow are `#[non_exhaustive]`.

---

## 9. Threats

| Id | Threat | Defence | Cost (measured unless marked) |
|---|---|---|---|
| T1 | classic CSRF: an attacker page auto-submits a form with the victim's cookies | policy check + session-bound token | 150 ns per unsafe request (`check_at`); a cross-site attempt is refused in 23 ns |
| T2 | login CSRF: the victim is signed in to the attacker's account | token bound to the pre-session (a lazy guest session) | same |
| T3 | forced logout | token on logout | same |
| T4 | token recovered from compressed responses (BREACH) | per-response masking | 28 ns per issue on Linux (the pad), plus the XOR |
| T5 | token reused in another session | MAC binds the session id | none extra |
| T6 | token reused for another action | optional scope binding | none while session id and scope fit one 64-byte block (56 bytes together); a second block adds about 65 ns |
| T7 | cookie tossing from a subdomain defeats naive double-submit | tokens are signed and session-bound, not compared to a cookie, so a tossed cookie cannot move a token between sessions; a *planted session cookie* (one the attacker holds a token for) is stopped by the `__Host-` prefix and, in `Strict`, by the request policy, not by the MAC | none |
| T8 | token forgery | 256-bit key, keyed BLAKE3, 128-bit tag | none extra |
| T9 | timing attack on the comparison | constant-time tag comparison | none extra |
| T10 | key compromise | key ids, rotation without logouts, short lifetimes, keys derived per purpose | rotation is operational |
| T11 | denial of service through verification | length checked before decoding; fixed work; no allocation | a wrong length is refused in 3.4 ns; garbage text in 35 ns; a forgery costs the same 116 ns as a valid token |
| T12 | clocks differ between nodes | skew tolerance on issue time | none |
| T13 | state change through a "safe" method (GET with side effects) | method classification; safe methods never pass as state-changing | part of building `RequestFacts`, 2.9 ns |
| T14 | `Origin: null` and stripped `Referer` | explicit policy for each case | 37 ns or less (an `Origin` parse) |
| T15 | cross-site top-level POST navigation | Fetch Metadata: `Sec-Fetch-Site: cross-site` on an unsafe method is refused | 19 ns with an allowlist to consult, about 2 ns [est.] without |

Measurements: [`docs/PERFORMANCE.md`](../docs/PERFORMANCE.md) (Linux, Ryzen 9 9950X3D, `0.6.0`).

Out of scope, named so nobody assumes otherwise: cross-site scripting defeats every CSRF defence, because script on the page can read the token; that is stopped by output encoding and the content security policy (shield-sec, web-net). Clickjacking is stopped by frame options and CSP `frame-ancestors`.

---

## 10. Architecture

```
src/
  lib.rs        crate docs, constants, re-exports
  csrf.rs       Csrf (immutable, cheap to share), Builder, rotation, the three verbs at three tiers
  key.rs        KeyId, the key ring, subkey derivation, wiping
  token.rs      Token, raw layouts, MAC input encoding, issue and verify core
  pad.rs        PadSource, OsPads (per-thread buffer, std)
  b64.rs        base64url codec (constant time, canonical, fixed length)
  binding.rs    Binding
  policy.rs     RequestFacts, MethodClass, FetchSite, origin matching, Mode
  verdict.rs    Verdict, Verified, Rejected, Reason, severity, OriginCheck
  once.rs       NonceStore, StoreError, MemoryStore (std)
  error.rs      Error (#[non_exhaustive])
```

- `Csrf` is immutable after construction. Rotation builds a new value; the application swaps it. No interior mutability on any shared path.
- Verify works on stack buffers only; token lengths are fixed, so every buffer size is a constant.
- The `std` feature adds the system clock, `OsPads`, `MemoryStore`, and the plain and `_with` calls; the `no_std` core has the `_at` calls.

---

## 11. Performance, efficiency, and scale

| Operation | Target | Measured (`0.6.0`) | How |
|---|---|---|---|
| `issue` | ≤ 300 ns | 112 ns (`issue_at`), 167 ns with clock and `OsPads` | keyed BLAKE3 over ~51 bytes (one block), a 22-byte pad from a buffered CSPRNG, SWAR base64url into an inline buffer |
| `verify` | ≤ 300 ns | 110 ns (`verify_at`), 142 ns with clock | SWAR fixed-length decode, one MAC, a 128-bit XOR compare |
| layer 1 policy | ≤ 50 ns | 1.3 ns (Fetch Metadata) to 37 ns (`Origin`) | byte comparisons on values the adapter already parsed |
| allocations on verify | 0 | 0 | stack buffers only (counting-allocator test) |
| locks or shared atomics on verify | 0 | 0 | immutable `Csrf`, swapped by the application on rotation |
| scale-out | linear | linear | stateless; any node verifies any token with the same key ring |
| against the best competitor | ≥ 20% faster | 3.2× faster issue, 3.1× faster verify (`csrf` 0.5 HMAC) | see `docs/PERFORMANCE.md` |

- Pad randomness: a per-thread buffer filled in bulk from the OS CSPRNG (mod-rand), so a mask costs nanoseconds, not a system call.
- Benchmarks (`criterion`) against the best existing Rust CSRF crates as dev-only comparisons. The target is at least 20% faster than the best competitor at equal or stronger security.
- No background threads, no timers, no I/O: nothing to slow down or fail under load.

---

## 12. Ecosystem and dependencies

### 12.1 Uses

| Crate | For | Status |
|---|---|---|
| `crypt-io` 1.1 | keyed BLAKE3 (`mac::blake3_keyed`), `Tag<N>` constant-time compare, HKDF, `Zeroizing` | published; no free-standing `ct_eq` for slices (`Tag<16>` covers the tag compare; anything more goes into crypt-io in its own change rather than pulling `subtle` directly) |
| `mod-rand` 1.0 | OS CSPRNG (`tier3::fill_bytes`) for pads and key generation | published; edition 2021, MSRV 1.75 (fine as a dependency) |
| `key-vault` 1.1 | not used: keys come in as 32 bytes; deriving them from a vault master is the application's call (D-083) | published |
| `clock-lib` | mocked time in tests, if the time seam needs it (O-3) | published |

No third-party runtime dependency of our own (crypt-io's audited primitives are the accepted exception). No async runtime. Version dependencies only, never `path`.

### 12.2 Needs (not built yet)

| Crate | For |
|---|---|
| `encode-lib` | base64url; until it exists the codec lives inside csrf-sec (D-005) |

### 12.3 Talks to

Session gates (session ids, the stale-session window, severity events), cookie-net (`__Host-` session cookie, `SameSite`), web-net and form-net (hidden field and header names), sentinel-sec (reasons as events), bouncer-io (strikes).

---

## 13. Testing

| Kind | Where | What it proves |
|---|---|---|
| unit | `src/*.rs` | every function and every `Ok` and `Err` path; names `test_<subject>_<condition>_<expected>` |
| attack | `tests/attacks.rs` | one test per threat T1 to T15, playing the attacker; each must fail to get through |
| exhaustive | `tests/tokens.rs`, `src/b64.rs` | every character of a token replaced with every byte value, every bit of the decoded token flipped; every byte value in every SWAR lane against the scalar code |
| property | `tests/properties.rs` (proptest, 512 cases each) | issue-then-verify always passes; any character change fails; another session, scope, or key fails; arbitrary bytes never verify or panic; the policy is total and fails closed; the validity window is exact to the second |
| format | `tests/tokens.rs`, `tests/once.rs` | both token formats rebuilt from their written description with crypt-io directly, byte for byte |
| one-time | `tests/once.rs` | single use, a spy store proving forgeries and issuing never reach it, failing, full, and restarted stores, exactly one winner among eight concurrent verifies |
| allocation | `tests/no_alloc.rs` | a counting global allocator: zero allocations on issue, verify, check, every rejection, and the one-time path, on Linux, macOS, and Windows |
| timing | `tests/timing.rs` | dudect-style Welch t-tests: the tag comparison does not depend on where tags differ, decoding does not depend on the characters; a control proves the method detects a real difference |
| fuzz | `fuzz/` (cargo-fuzz) | `verify` (nothing made by the fuzzer verifies), `mutate` (a changed token verifies only if its raw token is unchanged), `policy` (total; cross-site only through the allowlist; `null` never passes), `once` (single use against a model) |
| mutation | `.cargo/mutants.toml`, CI | cargo-mutants: every mutant of the crate is caught by a test (726 mutants: 655 caught, 71 do not compile); proven equivalent mutants are listed and excluded; pull requests run the changed code, a weekly job runs everything |
| real browsers | `examples/server.rs` | a complete std-only adapter; a Chromium-based browser's same-origin post passes, its cross-site and same-site posts are refused |
| no_std | CI | the core builds for `thumbv7em-none-eabi` |
| platforms | CI | Linux, macOS, Windows on stable and 1.85; timing and fuzz smoke runs on Linux |

---

## 14. Open decisions

Technical questions are decided at design lock (`0.2.0`) and recorded in the decision log.

| Id | Question | Recommendation |
|---|---|---|
All seven questions from `0.1.0` are answered (D-008 to D-014). None is open.

| Id | Question | Answer |
|---|---|---|
| O-1 | MAC input encoding | varint length prefixes (D-008) |
| O-2 | Where domain separation lives | per-key, per-kind subkeys (D-009) |
| O-3 | Time | Tier 3 takes `now`; Tier 1 and 2 read the system clock (D-010) |
| O-4 | One-time tokens | signed token with a nonce; MAC before store (D-011) |
| O-5 | Missing reasons | `NotYetValid`, `Unverifiable`, `AlreadyUsed`, `StoreUnavailable` (D-012) |
| O-6 | Codec | constant-time arithmetic, canonical only (D-013) |
| O-7 | Publish `0.1.0` | done, 2026-10-21 (D-014) |

---

## 15. Ideas parking lot

Each idea is a hypothesis with a method and an expected cost, tried in the phase noted or later.

Outcomes: key fingerprints adopted (D-041); forgery-rate feedback adopted as documentation (D-047); session epoch, audience, custom-header, simple-content-type, and store-free replay filter rejected with reasons (D-042 to D-046); mutation testing adopted (D-059, D-062); shadow mode kept as a recipe (D-082); the adapter conformance kit left for after 1.0 (D-085). Every idea here has an outcome.

- **Shadow mode for policy changes (0.5).** Hypothesis: operators moving from `TokenOnly` to `Strict`, or tightening the allowlist, need to see what the new policy would refuse before enforcing it, or they will not tighten it at all. Method: a `check` variant that enforces the current configuration and also reports the verdict a candidate configuration would give, for logging only. Cost [est.]: one extra layer-1 decision (≤ 50 ns) when enabled; nothing otherwise. **Outcome:** no new API; a recipe with a second `Csrf` built from the candidate settings (D-082).
- **Session epoch binding.** Hypothesis: binding a session generation counter (bumped by the gates on password change or privilege change) into the MAC revokes every outstanding token for a session without changing the session id. Method: optional `epoch: u64` in the MAC input. Cost [est.]: 8 bytes of MAC input, ~0 ns. **Outcome:** rejected as a field, kept as a recipe (D-043).
- **Custom-header fact.** Hypothesis: for JSON APIs, requiring a non-simple request header (which forces a CORS preflight) blocks cross-site form posts with no token at all, as a layer-1 fact for `PolicyOnly`. Method: `RequestFacts::custom_header(bool)`. Cost [est.]: ~1 ns. **Outcome:** rejected (D-045).
- **Audience binding.** Hypothesis: multi-tenant hosts sharing one key ring can bind the target origin into the MAC so a token rendered for tenant A never verifies on tenant B, even with a colliding session id. Method: an optional audience field in the MAC input. Cost [est.]: one extra BLAKE3 block only when the audience pushes the input past 64 bytes. **Outcome:** rejected as a field, kept as a recipe (D-044).
- **Key-commitment check on rotation (0.2).** Hypothesis: a misdeployed cluster (two nodes holding different bytes under the same key id) fails silently as `BadMac` storms that look like an attack. Method: expose a short public fingerprint per key id (keyed BLAKE3 of a fixed label under the subkey, 8 bytes) so deployment tooling can compare rings across nodes without revealing keys. Cost [est.]: one BLAKE3 per key at construction; nothing per request. **Outcome:** adopted as `KeyFingerprint` and `Csrf::keys()` (D-041).
- **Simple-content-type fact (0.3).** Hypothesis: a cross-site form post needs no CORS preflight only when its content type is "simple" (`application/x-www-form-urlencoded`, `multipart/form-data`, `text/plain`). JSON APIs that refuse simple content types on unsafe requests close the no-preflight path even for browsers without Fetch Metadata, with no token at all. Method: `RequestFacts::content_type(value)` and a `PolicyOnly` rule that refuses simple types when `Sec-Fetch-Site` is absent. Cost [est.]: ~5 ns, a few byte comparisons. **Outcome:** rejected (D-042).
- **Store-free single use for short windows (0.4).** Hypothesis: for one-time tokens with very short lifetimes (seconds), a per-node replay filter over recently consumed nonces (a rotating pair of fixed-size bit sets, cleared every lifetime) gives single use without a shared store when requests are pinned to one node. Method: a `NonceStore` implementation with a bounded false-positive rate (a false positive refuses a fresh token, fail closed). Cost [est.]: two bit-set probes per verify, fixed memory; no allocation after start. **Outcome:** rejected (D-046).
- **Adapter conformance kit (0.8).** Hypothesis: adapters break CSRF protection most often by passing the wrong value (a header from the wrong source, an own origin rebuilt from a proxied `Host`, an empty session id). Method: header sets captured from real browsers (Chromium, Firefox, Safari: same-origin, same-site, cross-site, navigation, `fetch`, privacy modes) as a test table that a framework adapter runs against its own request type, expecting the documented verdict for each. Cost: none at run time; test-only data. **Outcome:** left for after 1.0, as test data outside the API (D-085).
- **Mutation testing (0.7).** **Outcome:** adopted (D-059, D-062). Hypothesis: a test suite can pass while missing whole behaviours; mutating the code (flip a comparison, drop a check, return early) and requiring some test to fail for every mutant shows what the tests really pin down. Method: `cargo-mutants` over `token.rs`, `b64.rs`, `policy.rs`, `key.rs`, and `csrf.rs`, every surviving mutant either killed by a new test or recorded as equivalent. Cost: CI minutes only, run per release.
- **Forgery-rate feedback.** Hypothesis: `BadMac` rates per session are a strong signal of an active attack against that user. Method: document the event shape for sentinel-sec; no state in this crate. Cost: none here. **Outcome:** adopted as documentation (D-047).

---

## 16. Decision log

| Id | Date | Decision | Reason |
|---|---|---|---|
| D-001 | 2026-10-21 | The anti-forgery primitive moves out of gate-net into this crate | it is protocol-free, needed by web-net and other web services alike, and has its own threat model; gate-net keeps sessions |
| D-002 | 2026-10-21 | Stateless signed tokens by default; stateful one-time tokens behind a `TokenStore` seam | nothing to store or replicate on the common path, so verification scales linearly across nodes |
| D-003 | 2026-10-21 | Keyed BLAKE3 with a 128-bit tag | a 128-bit tag puts online forgery out of reach; BLAKE3 keyed mode is the fastest audited MAC available through crypt-io |
| D-004 | 2026-10-21 | Per-session tokens, masked per response | multi-tab browsing and the back button keep working, while BREACH cannot recover the token |
| D-005 | 2026-10-21 | In-house base64url until `encode-lib` exists | a fixed-length codec is small, and no third-party dependency is taken for it |
| D-006 | 2026-10-21 | No async runtime; approved exception to the REPS tokio clause | the crate does no I/O and never blocks; a runtime would be dead weight |
| D-007 | 2026-10-21 | Name `csrf-sec`, home `sec-collection` | every security control in the stack is `-sec`; the crate is protocol-free like customs-sec |
| D-008 | 2026-10-21 | MAC input length-prefixes the session id and the scope with LEB128 varints (O-1) | plain concatenation is ambiguous: (`"ab"`, `"c"`) and (`"a"`, `"bc"`) give the same input. Varints are canonical for any length, cost one byte for short values, and need no length limit or error path |
| D-009 | 2026-10-21 | Domain separation by subkey: one subkey per key id and token kind, derived at construction as keyed BLAKE3(application key, label, key id); the application key is not kept (O-2) | separation in the key is stronger than a text prefix in the input; dropping the 11-byte prefix keeps a 43-character session id in one BLAKE3 block (derived: 8 + 43 = 51 bytes); one derivation per key, once |
| D-010 | 2026-10-21 | Tier 3 takes `now` as unix seconds; Tier 1 and 2 read the system clock under `std`; no clock-lib dependency (O-3) | the `no_std` core has no clock; clock-lib's `Clock` trait needs `std`; explicit time makes every boundary test deterministic without a mock |
| D-011 | 2026-10-21 | One-time tokens are signed tokens with a 128-bit nonce; the `NonceStore` (renamed from `TokenStore`) holds outstanding nonces and is consulted only after MAC, lifetime, and scope pass (O-4) | the stored-value design let a cross-site attacker submit a wrong token with the victim's cookies and burn the victim's one-time token, and sent every forged request to the shared store; checking the MAC first closes both |
| D-012 | 2026-10-21 | Reasons added: `NotYetValid` (5), `Unverifiable` (5), `AlreadyUsed` (20), `StoreUnavailable` (5). `RetiredKey` is a pass flag, not a reason. `WrongScope` means "unscoped token on a scoped binding"; a different scope is `BadMac` (O-5) | every failure needs an accurate name; a scope inside the MAC cannot be recovered, so claiming `WrongScope` for it would let a forgery lower its own severity |
| D-013 | 2026-10-21 | base64url codec in constant-time arithmetic (no lookup tables), canonical text only (O-6) | table lookups indexed by token bytes leak through the cache to a co-located attacker; non-canonical decoding would let a changed character still verify |
| D-014 | 2026-10-21 | `0.1.0` published to claim the name (O-7) | the name is the public identity of the crate |
| D-015 | 2026-10-21 | `issue` returns `Result<Token, Error>`; `Token` is an inline buffer, not a `String` | if the CSPRNG or the clock fails, no token is minted and nothing panics (fail closed); an inline token makes issue allocation-free and works without `std` |
| D-016 | 2026-10-21 | A `Binding` value (session, scope, previous session, one-time store) replaces the `Scope` type and per-variant methods: three verbs (`issue`, `verify`, `check`) at three tiers (plain, `_with`, `_at`) | one small surface instead of a method for every combination; adding a binding field later is not a breaking change |
| D-017 | 2026-10-21 | Key roles: signing, accepted (verify only, staged), retired (verify only until a time); at most 16 keys | clusters need the new key on every node before any node signs with it; single-node rotation keeps `rotated()` |
| D-018 | 2026-10-21 | With no Fetch Metadata and no `Origin`, a present `Referer` whose origin does not match is refused (`OriginMismatch`), not handed to the token | a foreign `Referer` on an unsafe request is evidence of a cross-site form post; the OWASP CSRF guidance blocks it |
| D-019 | 2026-10-21 | Unknown `Sec-Fetch-Site` values are treated as absent, never as same-origin | fail closed: the request falls through to the `Origin` and `Referer` checks and the token |
| D-020 | 2026-10-21 | An empty session id cannot be bound: `issue` refuses (`EmptySession`), verify refuses (`Unverifiable`) | a token bound to nothing would be valid for every anonymous visitor, which is login CSRF (T2) |
| D-021 | 2026-10-21 | `no_std` means `no_std` with `alloc` | crypt-io needs `alloc`; the verify path still allocates nothing, proven by test |
| D-022 | 2026-10-21 | Origins compare scheme and host ASCII case-insensitively with default ports normalized; anything that is not a well-formed serialized origin never matches; user information in a `Referer` never matches | browsers serialize origins in lowercase without default ports, but adapters may not; a lenient parser is a bypass |
| D-023 | 2026-10-21 | Validity window: expired when `now > issued_at + lifetime`, not yet valid when `issued_at > now + skew`; `issue` refuses clocks outside 2020 to 2156 | exact, testable boundaries; no token is minted with a meaningless time |
| D-024 | 2026-10-21 | Keys whose 32 bytes are all equal are refused | catches an unset or zeroed key buffer, the most common key bug, at construction |
| D-025 | 2026-10-21 | `FIELD_NAME` (`csrf_token`) and `HEADER_NAME` (`x-csrf-token`) constants | adapters, web-net, and form-net agree on names without a convention document |
| D-026 | 2026-10-21 | `Token` has no `PartialEq`, and its `Debug` is redacted; `Csrf`'s `Debug` shows key ids and settings only | tokens are bearer values for a session: no variable-time comparison by accident, nothing secret in logs |
| D-027 | 2026-10-21 | Phases re-cut: the request policy, modes, and builder join `0.3.0` (they share `Verdict`, `OriginCheck`, and `check`); one-time tokens become `0.4.0`; `0.5.0` is feature completion (bare-metal `no_std` check, remaining ideas tried, docs) | nothing moves later; work moves earlier, so `0.3.0` ships a complete `check` instead of a half API |
| D-028 | 2026-10-21 | The `--no-default-features` CI run tests the library and integration tests, not doctests | doctests show the default (`std`) API; the `no_std` surface is covered by unit and integration tests that use the `_at` calls |
| D-029 | 2026-10-21 | MAC inputs up to 128 bytes are hashed in one call from a stack buffer, which is then cleared (best effort: zeroing kept by `black_box`, since the crate forbids `unsafe`); longer inputs are streamed through crypt-io's `Blake3Mac`, which wipes its state on drop | one call is the fast path for real session ids; the cleared copy may be the session secret; stack residue inside the hash function is outside what safe Rust can reach |
| D-030 | 2026-10-21 | In `RequestFacts`, an empty header value counts as absent | adapters commonly pass `""` for a missing header; treating it as present-but-foreign would refuse every such request, while treating it as absent still leaves the token to decide |
| D-031 | 2026-10-21 | `OsPads`: a 2 KiB buffer per thread, refilled from the OS through `mod-rand`, used bytes cleared, wiped at thread exit; requests over 512 bytes read the OS directly; `OsPads::refill()` for forked workers | about 90 pads per system call [derived]; no lock; after `fork`, repeated pads cannot help an attacker (see `pad.rs`), and `refill` removes even that |
| D-032 | 2026-10-21 | When nothing is configured to compare against (no `own_origin`, no allowlist), a present `Origin` or `Referer` cannot be judged and the token decides; `null` and malformed values are still refused | refusing would break every deployment whose adapter omits `own_origin`, and the token still has to pass in `Strict`; `null` is never an allowed origin, so refusing it needs no configuration |
| D-033 | 2026-10-21 | `FetchSite::parse` ignores surrounding spaces and tabs; the value itself must match exactly | HTTP parsers strip optional whitespace, but an adapter might not; script cannot set this header, so trimming widens nothing |
| D-034 | 2026-10-21 | `docs/API.md` is compiled as a doctest (`#[doc = include_str!]` under `cfg(doctest)`) | every example in the reference is checked against the build on every CI run |
| D-035 | 2026-10-21 | The `NonceStore` records **used** nonces, not outstanding ones: one atomic `consume(&NonceUse)` (set-if-absent) on a verify whose MAC passed; issuing never touches the store. Supersedes the insert-on-issue half of D-011 before any release shipped it | the MAC already proves issuance, so remembering issued tokens is redundant. Pages are rendered far more often than forms are submitted, so issue-time writes and records for never-submitted tokens were the bulk of the store's load and memory; now the issue path is stateless, cannot fail on a store, and the store holds only submitted tokens. `NonceUse` is `#[non_exhaustive]` so fields can be added without a breaking change |
| D-036 | 2026-10-21 | A one-time binding always checks the token, whatever the mode; in `PolicyOnly` the policy runs first, then the token | binding a store asks for single use; skipping the token in `PolicyOnly` would silently drop that guarantee (fail closed) |
| D-037 | 2026-10-21 | `MemoryStore`: 64 shards behind their own locks, keyed by nonce with an unkeyed hash of its first eight bytes, at most `capacity / 64` per shard; a full shard drops expired records and otherwise refuses (`StoreError::Full`, so `StoreUnavailable`); a poisoned lock is used as is | nonces are random and never client-chosen (`consume` runs only after the MAC), so a flood-resistant hash buys nothing; refusing beats evicting, because evicting an unexpired record would let a used token pass again; no critical section can leave the map half-updated |
| D-039 | 2026-10-21 | `MemoryStore` refuses (as already used) every token issued at or before the second it started; `MemoryStore::starting_at` sets the start explicitly | a used-nonce memory forgets on restart, which would let a token used before the restart pass once more; refusing older tokens keeps a restart fail-closed. The boundary second is refused too, because a sub-second restart could otherwise replay a token from that second; the cost is that a page rendered in the store's first second must be reloaded |
| D-040 | 2026-10-21 | Records are kept until `issued_at + lifetime + skew` | a node whose clock lags by up to the skew still accepts the token, so the record must outlive it there too |
| D-041 | 2026-10-21 | Adopted from the ideas list: `KeyFingerprint` (8 bytes of keyed BLAKE3 over a fixed label under the session subkey), `Csrf::keys()` with `KeyInfo`, and `Csrf::key_fingerprint(id)` | clusters need to confirm every node holds the same ring without moving keys around; the fingerprint input starts with `c`, never a token version byte, so it can never equal a tag computation, and a PRF output reveals nothing about the key; cost is one BLAKE3 call per key when asked |
| D-042 | 2026-10-21 | Rejected: a simple-content-type fact in layer 1 | every browser that enforces the CORS preflight also sends `Origin` on cross-origin unsafe requests, which layer 1 already checks; content-type gates have a history of bypasses (Flash, `sendBeacon` with a `Blob`, servers parsing `text/plain` as JSON), and offering one would invite relying on it |
| D-043 | 2026-10-21 | Rejected as a field: session epoch binding. Documented as a recipe instead: bind `session id + generation` | the existing session binding already does it with no new surface and no format change |
| D-044 | 2026-10-21 | Rejected as a field: audience binding. Documented as a recipe: prefix the scope or session id with the tenant, or give each tenant its own key id | same capability through existing, length-prefixed fields |
| D-045 | 2026-10-21 | Rejected: a custom-header fact (`X-Requested-With` style) | it only forces a CORS preflight, which `Origin` and Fetch Metadata already cover for every browser that preflights; it adds a second, weaker way to pass layer 1 |
| D-046 | 2026-10-21 | Rejected: a store-free replay filter (rotating bit sets) | it is single use only on the node that saw the first use, so behind a load balancer it silently is not; false positives refuse fresh tokens; `MemoryStore` already gives exact single-node semantics at about 40 bytes per used token |
| D-047 | 2026-10-21 | Adopted as documentation: what to log on a refusal (`reason`, `severity`, `key_id`, never the token or session id) and how detection layers use reason rates | no state belongs in this crate; the verdict already carries everything a detection layer needs |
| D-048 | 2026-10-21 | `KeyRole` is public and `#[non_exhaustive]` | `KeyInfo` reports it; new roles stay a non-breaking change |
| D-049 | 2026-10-21 | CI builds the `no_std` core for `thumbv7em-none-eabi` on stable and 1.85, with and without `alloc` | a host build with `no_std` set can still link `std` through a dependency by accident; a target without `std` cannot |
| D-050 | 2026-10-21 | The tag comparison is one 128-bit XOR tested once, behind `black_box`, instead of crypt-io's `Tag::ct_eq` | measured 50 ns for `Tag::ct_eq` (subtle's per-byte barriers) against about 1 ns; there is no loop to exit early and no branch on a byte, so the time does not depend on the data; the statistical timing test in `0.7.0` checks it. A faster `Tag::ct_eq` belongs in crypt-io as its own change |
| D-051 | 2026-10-21 | The base64url codec handles full blocks eight lanes per `u64` (SWAR), with the one-character code for the tail; still no table and no branch on token bytes | decode 44 to 29 ns, encode to 20 ns (measured); every lane is tested against the scalar code for every byte value, and every intermediate lane value stays within 0 to 255, so lanes never carry into each other |
| D-052 | 2026-10-21 | Benchmarks of record run on Linux; `dev/bench-compare` (outside the published crate) holds the competitor comparison | this machine's local Windows linker setup adds up to 60 ns to small `memcpy` calls; the comparison's third-party crates must never reach the published crate or its dependency audit |
| D-053 | 2026-10-21 | With `Sec-Fetch-Site: same-site` or `cross-site`, only the allowlist can pass a request; the site's own origin no longer counts there | the browser has already said another site sent it, so the own origin cannot vouch for it; the attack path becomes the cheapest one (19 ns, and no parsing at all without an allowlist) |
| D-054 | 2026-10-21 | Origin parsing splits the scheme at the first `:`, checks character classes with 128-bit sets, and passes a value byte-identical to a well-formed `own_origin` without a second parse | `Referer` match 51 to 23 ns; origins are public, so a bit-set lookup indexed by them leaks nothing |
| D-055 | 2026-10-21 | Pads keep coming from the OS generator, even though a user-space generator seeded from it would cut `issue` by about 20 ns on Linux | the operating system's generator stays the only source of randomness in the crate; 28 ns is far inside the budget |
| D-056 | 2026-10-21 | The timing test copies every sample of both classes into one shared, 64-byte-aligned buffer before timing it, crops each class's slowest 10 percent, and compares with Welch's t; CI fails above \|t\| = 10 with 200,000 samples per class, releases are checked at \|t\| < 4.5 with 2,000,000 | inputs at different addresses differ in more than their data: the first run read t = 60.7 locally (cache-line straddles), and with separately aligned buffers the CI runner still read t = -16.4 (4 KiB aliasing on its CPU). The generated code was checked and has no data-dependent branch (the compare is `mov`, `or`, `sete`; the decoder is straight-line vector code). From one shared buffer the tag comparison reads -0.35 on CI and 0.6 to 4.2 locally, decoding -2.41 and under 0.8. Shared runners are too noisy for 4.5, and a control that must exceed 100 keeps the method honest |
| D-057 | 2026-10-21 | Four fuzz targets with invariants, not only crash checks; CI builds them and runs each for 30 seconds on every push | a fuzzer that only looks for panics would miss a forgery; each target asserts the security property it exercises (60 seconds per target locally: about 17.5 million inputs, no finding) |
| D-058 | 2026-10-21 | `proptest` 1.6 as a dev-dependency (as in clock-lib), alongside the existing exhaustive tests | exhaustive tests cover the fixed-size spaces (characters, bits, lanes); properties cover the unbounded ones (session ids, scopes, times) with shrinking |
| D-059 | 2026-10-21 | Mutation testing with cargo-mutants: every mutant must be caught; the proven equivalent ones are excluded in `.cargo/mutants.toml` with the argument beside each | the first run left 29 of 764 mutants alive. Two were real test gaps in the decoder: with `\|` swapped for `^` in the tail's error accumulator, two invalid characters in one group cancel each other's flag, so a session token with invalid characters at positions 56 and 57 would have decoded; no test had two bad characters in one group. Fixed with an exhaustive two-invalid-characters test and per-character accumulation (`err \|= c` for each), which mutation testing can check. Others were weak tests (the default lifetime's value, `accepts`, `mode`, `allow_same_site`, `KeyId` display, an even number of equal key deviations, a `Referer` fast-path length that a garbage own origin could have exploited, the pad pool's threshold), each now pinned. The rest are equivalent: OR of non-overlapping bit fields, `builder()` being `Builder::default()`, an always-false `is_empty`, checks that a later check repeats, and `wipe`, whose effect safe code cannot observe. Result: 726 mutants, 655 caught, 71 do not compile, none missed |
| D-060 | 2026-10-21 | The decoder's byte packing moved into `byte0`, `byte1`, `byte2`; the encoder kept its inline expressions | exclusions by function name survive edits, where exclusions by line number would not; a measured A/B showed the encoder 1 to 2 ns slower with helpers, so it keeps its expressions and is excluded as a whole (its only `\|` are equivalent) |
| D-061 | 2026-10-21 | API review against a complete adapter (`examples/server.rs`, std only) and a real browser: no change to the public API. Considered and rejected: a key-generation helper (keys must be persisted; `OsPads` or crypt-io serve tests and demos), `Option`-taking setters on `RequestFacts` (an empty value already means absent), and a form-body parser (protocol-free) | the adapter needed nothing the API lacks; every value maps to one call; adding surface without need would be API debt at 1.0 |
| D-062 | 2026-10-21 | CI runs cargo-mutants on the changed code of every pull request (`--in-diff`), and a separate weekly workflow runs the full set | a full run takes about 3 minutes on 8 jobs locally and far longer on a 4-core runner; the diff run keeps every change honest at the cost of seconds |
| D-063 | 2026-10-21 | The adapter guide in `docs/API.md` tells adapters to mark pages that carry a token `Cache-Control: private, no-store` and never to put a token in a URL | a shared cache serving one user's page to another would hand over a token for the first user's session; URLs leak into logs, history, and `Referer` |
| D-064 | 2026-10-21 | (Shipped in `0.7.0`.) The decoding timing test uses one raw token under two masks (one turning most of the text into `A`, one spread over the alphabet), so everything after unmasking is identical; a reading over the threshold is measured again with twice the samples, up to three attempts, and the mean difference per call is printed | the first decoding test compared two different forged tokens, so more than the decoder differed; on one CI run it read t = -21.9 and on the next -2.4 with the same code, which is noise behaving like noise; a real leak is consistent and grows with samples, so it still fails all three attempts. Local readings: mean differences of 0.004 to 0.013 ns per call against a 78 ns control |
| D-065 | 2026-10-21 | `0.9.0` adversarial review by an independent reviewer told to break the crate; every finding fixed test-first in `tests/review.rs` | no way was found to make verify or check pass a request built without the key or the victim's token; one medium and several low findings, below |
| D-066 | 2026-10-21 | Medium: `MemoryStore` limits each session to 64 records at once (`with_session_limit`), keeps a session's records in one shard, refuses at once when nothing in a full shard has expired (earliest-expiry bound, no scan), and reports `StoreError::SessionLimit` | one session (an attacker's own, even a guest session) could fill the store with its own valid uses and refuse every other user's one-time actions for twelve hours, and each refusal scanned the whole shard under its lock (7.6 µs at a million records). Now one session holds at most its quota, and a full shard answers in constant time |
| D-067 | 2026-10-21 | One-time tokens get their own lifetime, `Builder::once_lifetime`, default one hour (`DEFAULT_ONCE_LIFETIME`), never longer than the general lifetime | records, and any abuse of the store, last an hour and a minute instead of twelve hours; a payment form left open longer fails as `expired`, which is benign and fail-closed |
| D-068 | 2026-10-21 | An `own_origin` that is given but malformed counts as configured and matches nothing | a trailing slash in configuration (`https://example.com/`) silently turned the `Origin` and `Referer` checks off; now it refuses, and the mistake shows at once |
| D-069 | 2026-10-21 | A malformed or `null` `Referer` is refused even with nothing configured, as `Origin` already was | the docs said so and the code did not |
| D-070 | 2026-10-21 | `MemoryStore::new` starts one minute (the default skew) ahead of the clock; a clock before 2020 makes it refuse everything | a clock stepped back by up to a minute across a restart can no longer let a used token pass again; a clock before 2020 had set the start to 0, which switched the restart protection off. Further steps need a persisted high-water mark (`starting_at`), documented |
| D-071 | 2026-10-21 | Times past the range a token can reach fail closed: `Builder::retired` with a retire time past 2156 is `Error::InvalidRetireTime`, `rotated_at` with such a `now` is `Error::Clock`, `purge_expired` with such a `now` does nothing | a time in milliseconds where seconds were meant made a retired key valid for centuries, or forgot every used nonce |
| D-072 | 2026-10-21 | Rotation retires the old key one second later (`now + lifetime + skew + 1`) | a peer up to the skew ahead could sign at `now + skew`, valid through `+ lifetime` inclusive, while a retired key verifies only while `now < until`; that token was refused in its last valid second |
| D-073 | 2026-10-21 | Docs corrected: the MAC does not stop a planted session cookie, the `__Host-` prefix and the request policy do; adapters pass the effective method after overrides and never let an override turn a safe method unsafe; `policy()` returning `Ok(NoFacts)` is not a pass; detection layers score all non-benign reasons, because a forger can choose `malformed` or `unknown_key`; example keys are public placeholders | each was accurate-sounding text that would have led an integrator into an unsafe setup |
| D-074 | 2026-10-21 | The key comparison used for promotion folds the two subkeys in registers instead of copying one into crypt-io's `Tag` (a `Copy` type that is never wiped), and the unsent half of each MAC output is wiped | fewer copies of key material outlive the call that needed it (D-080 completes this and states the limit precisely) |
| D-075 | 2026-10-21 | Second adversarial review, of the first review's fixes, by a reviewer who had not seen them; every finding fixed test-first in `tests/review.rs` (`r2_*`) | again no forgery; two paths let a used one-time token pass a second time (D-076, D-077), one sizing gap (D-078), and smaller items |
| D-076 | 2026-10-21 | Nodes sharing a one-time store must use the same `once_lifetime`; documented with the upgrade path from 0.8 (`once_lifetime(lifetime)` on new nodes until the rollout ends). Not changed in code | the record's expiry comes from the consuming node's setting and the token does not carry it, so a node with a longer setting accepts a token again once a shorter-lived record expired. Tying records to the general lifetime would fix it at the cost of twelve-hour records, which would cut the per-session quota to 64 one-time actions per twelve hours and multiply store memory by twelve; carrying the lifetime in the token would change the format. The same rule already holds for keys: a cluster shares its configuration |
| D-077 | 2026-10-21 | `MemoryStore` remembers, per shard, the latest expiry it has dropped (`forgotten_below`); a use expiring before it is refused as already used | a purge driven by one clock followed by a verify on an earlier one (a clock stepped back, a request time older than the purger's, or a one-second race with zero skew) found the record gone and passed the token again. A valid token on a forward-moving clock always expires after anything already dropped, so this refuses nothing legitimate |
| D-078 | 2026-10-21 | The session limit is capped at an eighth of a shard (`capacity / 512`), at least 1; `MemoryStore::session_limit` reports it; sizing guidance is 512 times the limit | at the old guidance (64 times the limit) one session's quota equalled its whole shard, so one session could still lock out every other session in that shard |
| D-079 | 2026-10-21 | `StoreError::SessionLimit` is reported as a new reason, `TooManyUses` (`too_many_uses`, severity 10), apart from `StoreUnavailable` | operators need to tell quota abuse (an attack signal) from a store outage. The many-sessions limit of the quota and the advice to rate-limit one-time issuing are documented |
| D-080 | 2026-10-21 | The builder reserves its key buffer for `MAX_KEYS` and never grows it (a 17th key is wiped and refused at `build`), the subkey vector is sized before it is filled, and the expected tag is wiped after the comparison | a growing `Vec` frees its old buffer without wiping it, which left raw keys and subkeys in freed heap memory; the expected tag is a valid tag for the attacker's header and the victim's session. Copies a move leaves on the stack are out of reach of safe Rust; the docs now say so instead of claiming no copy outlives the call |
| D-081 | 2026-10-21 | Documented: `rotated` refuses on a broken clock (build a new `Csrf` instead for an emergency rotation); the 0.9 policy changes (a malformed `own_origin`, such as a trailing slash or a Unicode host, now refuses; a non-URL `Referer` from a non-browser client is refused with nothing configured) are in the upgrade notes | both fail closed by design, and both can surprise an upgrade |
| D-082 | 2026-10-21 | Shadow mode (parking lot) gets no API: to try a stricter policy, build a second `Csrf` from the candidate settings and log its `check_at` (or `policy`) verdict next to the enforcing one; a recipe in `docs/API.md` | the candidate is just another configuration, and `Csrf` is cheap to build and share; a dedicated call would freeze one shape of comparison into the 1.0 API for something two existing calls already do |
| D-083 | 2026-10-21 | No `key-vault` feature: keys come in as 32 bytes, and deriving them from a vault master (HKDF over a vault secret, say) is the application's call | an optional feature would pull key-vault's third-party dependencies into the tree and tie csrf-sec's releases to key-vault's; the boundary is one `[u8; 32]`, documented with the recipe |
| D-084 | 2026-10-21 | `Sec-Fetch-Mode` is not a request fact | the forgery question is where the request came from, which `Sec-Fetch-Site` and `Origin` answer; the mode (navigate, cors, no-cors) does not change it, and a policy that keyed on it would refuse legitimate requests without stopping any forgery. `RequestFacts` can gain fields later without breaking callers, since it is built through methods |
| D-085 | 2026-10-21 | The adapter conformance kit is left for after 1.0, as test data outside the public API | it is a table of captured browser header sets for adapters to run, which needs no change to this crate's API; 0.8 checked a complete adapter against real browsers (`examples/server.rs`) |
| D-086 | 2026-10-21 | No separate fuzz target for the base64url decoder | the decoder is private; the `verify` and `mutate` targets feed arbitrary and mutated text straight into it through the public API, and unit tests compare every SWAR lane with the scalar code and every invalid character position |
| D-087 | 2026-10-21 | 1.0 audit (DIRECTIVES 3, item 10): property tests added for every section-4 invariant that lacked one (one-time character changes, forgeries never named benign, every non-safe method unsafe, `Origin: null` refused); the no-allocation test now reaches every refusal reason and the streamed MAC; docs corrected where they disagreed with the build; `cargo doc` checked in CI with default, no default, and all features | the audit compared every doc claim with the code and every planned item with what shipped; each disagreement is fixed or recorded here |
| D-088 | 2026-10-21 | Expiry is optional: `Builder::no_expiry` makes a token live as long as its session; the issue time is still checked against the skew, the lifetime becomes the rotation grace (a rotated-out key verifies one lifetime plus skew longer), and one-time tokens always expire (their lifetime is then not capped by the lifetime). Default unchanged: twelve hours | OWASP's cheat sheet says not to put expiry timestamps in CSRF tokens, since they are not access tokens; the default keeps the expiry because it caps a leaked token's useful life and gives rotation a point at which old tokens are gone. Both are reasonable, so it is the operator's choice, as one builder call. The token format is unchanged (the issue time is still carried and still bounds rotation) |
| D-089 | 2026-10-21 | Checked against OWASP's CSRF Prevention Cheat Sheet point by point. Deliberate differences: (1) expiry by default (D-088); (2) no random value inside the MAC: OWASP adds one so tokens differ, and here the fresh pad masking every response does that, while a session-bound MAC has no collision that matters. Guidance OWASP gives the application is documented: `Vary`, forwarded headers, `allow_same_site` and subdomain takeover, HTTPS and HSTS, attaching the token only to your own origin, client-side CSRF | "follows OWASP" should be checked, not assumed; where the crate differs, the reason is written down |
| D-090 | 2026-10-21 | 1.0 is held: main returns to the 0.9 line (0.9.1), and 1.0 waits on the checklist in `ROADMAP.md`: a real integration, a shared one-time store, test vectors, `cargo semver-checks`, `SECURITY.md`, a third review, long fuzzing, and the full gate on the final commit | 1.0 freezes the API until 2.0 and a crates.io version cannot be taken back; the API has not yet been used by the gates and web-net, where a missing argument would show. The 1.0.0 merge was never tagged or published |
| D-091 | 2026-10-28 | Token test vectors (`tests/vectors.rs`, `docs/TEST_VECTORS.md`) are rebuilt in CI by a second implementation of the format: Python, with a BLAKE3 written from its specification and checked against BLAKE3's empty-input hash (`dev/reference/vectors.py`) | the reconstruction tests in `tests/tokens.rs` and `tests/once.rs` use crypt-io, the crate's own dependency, so a change there could move the crate and the check together; fixed strings plus an implementation sharing no code with the crate catch that, and prove the format description in `API.md` is complete. All nine values matched on the first run |
| D-092 | 2026-10-28 | Third adversarial review, of 0.9.1 and everything since the second; every finding fixed test-first (`tests/review.rs`, `r3_*`) | no forgery; one way to pass a one-time token twice after a configuration change, and smaller items, below |
| D-093 | 2026-10-28 | A one-time binding checks and consumes its token on safe methods too, in every mode | the docs said it always did; `check` returned early for `GET`, so a one-time `GET` link (email confirmation, unsubscribe) was neither verified nor consumed. A binding with a store is an explicit request for a one-time check, so the method does not exempt it |
| D-094 | 2026-10-28 | The default one-time lifetime is `min(lifetime, 1 hour)` whatever the expiry setting; only an explicit `once_lifetime` may exceed the lifetime, and only with `no_expiry` | 0.9.1 raised the default to an hour under `no_expiry`, so nodes (or an old and new `Csrf`) sharing a store could disagree without anyone setting it, and a used token passed again after the shorter record was purged (D-076's rule broken silently). Docs now say to set it explicitly in a cluster and compare `once_lifetime()` across nodes |
| D-095 | 2026-10-28 | Rotation retires the old key after the longest token lifetime, `max(lifetime, once_lifetime) + skew + 1`, and `Builder::retired`'s limit uses the same | with `no_expiry` the one-time lifetime can exceed the lifetime, and outstanding one-time tokens were refused as `unknown_key` before they expired |
| D-096 | 2026-10-28 | With `no_expiry`, a `now` past the last second any expiring token could reach (`2156 + lifetime + skew`) is refused as `expired` | keeps D-071's rule that out-of-range times (milliseconds for seconds) fail closed |
| D-097 | 2026-10-28 | Docs: under `no_expiry` the session value is regenerated at login, never reissued after logout, never a user or account id; rotation with `no_expiry` ends forms older than the grace; the minimal `NonceStore` example is marked test-only | each would have led an integrator into an unsafe or surprising setup |
| D-098 | 2026-11-02 | Minimum `crypt-io` raised to 1.2.2 | crypt-io below 1.2.2 locks `ctutils` 0.4.2 (RUSTSEC-2026-0385) through its weak `hmac?/zeroize` feature. `cargo tree` shows it is never built here, so no release was affected, but a security crate should not set off a consumer's `cargo audit`. CI generates a fresh lockfile and never saw it; only a stale lockfile does |
| D-099 | 2026-11-08 | A shared one-time store needs only set-if-absent with an expiry; `tests/cluster.rs` holds every implementation to that, with several independently built nodes racing. No new API to check the cluster rules: nodes compare `key_fingerprint` and `once_lifetime()`, as the docs say, until a real integration shows a single value is needed | the store contract is what a cluster's gates must provide, so it is proven before they exist; a combined configuration fingerprint would be a public name to live with until 2.0, chosen before anyone has deployed a cluster |
| D-100 | 2026-11-08 | Performance since v0.9.0 checked by reading the hot-path diff, not by timing: a select for the expiry bound, one `store.is_none()` test in `check_at`, one comparison in `MemoryStore::consume` | an A/B benchmark on the shared machine (other sessions' soak and fuzz jobs on about eight cores) moved v0.9.0 against itself by -55% to +119%, so it could show nothing; `perf` and `valgrind` are not installed. `PERFORMANCE.md` stays as measured until the full gate re-measures on a quiet machine |
| D-101 | 2026-11-11 | First integration read: web-net 0.9's CSRF step (`policy`, then `verify` once the token is read from the body) and gatekeeper-io 0.4's sign-in (`Binding::new(pre_session).scope("login")`, `check_at`). csrf-sec's API needed no change; its guide gains the scope rule for layered checks and the supported `policy`-then-`verify` split, pinned by a property test. Defects on the other side go to their sessions: web-net checks a guest with the bare pre-session value, so gatekeeper-io's scoped login token would fail there as `bad_mac` (a forgery, severity 40) on every sign-in; web-net's reason-to-code map sends `already_used`, `too_many_uses`, and `store_unavailable` to a generic code; gatekeeper-io's `CsrfRejected` signal drops the reason and severity; nothing runs the two together | a scope is MAC'd but never written into the token, so csrf-sec cannot tell a verifier that left the scope out from a forgery; the remedy is a shared binding, which only the layers can agree on. Reproduced with csrf-sec alone: the scoped login token passes gatekeeper-io's check and fails web-net's as `bad_mac` |
| D-102 | 2026-11-11 | `RequestFacts::from_headers(method, own_origin, lookup)` is the Tier 1 way to describe a request; the setters stay for adapters with no header lookup | checking a request took a four-call chain, and both the README and the API guide's shortest examples left out `Referer`, which drops the fallback for browsers without Fetch Metadata. One call that asks for all three headers cannot forget one. Held equal to the setters by a property test |
| D-103 | 2026-11-11 | `Csrf::generate_key()` (feature `std`) makes a key from the operating system's generator; the docs say to call it once and store the result | every application needs a key once, and the first integration made one by calling the token-mask generator (a Tier 3 trait). A stuck generator is still caught by `Csrf::new` as `WeakKey` |
| D-104 | 2026-11-11 | `PadSource` and `OsPads` become `RandomSource` and `OsRandom` | "pad" is a term of the masking scheme; a reader new to it cannot tell what the trait supplies. The error was already `Error::Random`. The trait also supplies one-time nonces, not only pads |
| D-105 | 2026-11-11 | Removed: `RequestFacts::with_class` (a second constructor), `FetchSite` from the public API (no public signature used it), `Token::len` and `Token::is_empty` (`Deref<Target = str>` already gives them) | one way to do each thing, and fewer names to sign off for 1.0. Neither dependent used any of them |
| D-106 | 2026-11-11 | `docs/API.md` lists every public item, checked by a script against the exports and every public function | the 1.0 freeze covers every public name; a name missing from the guide is one nobody reviewed |
| D-107 | 2026-11-11 | The site's own origin is configuration: `Csrf::new(key, own_origin)` and `Builder::own_origin`, parsed and checked at build; `Strict` and `PolicyOnly` refuse to build without one. `RequestFacts::own_origin` stays as a per-request override for one `Csrf` serving several sites, and an override given empty or malformed matches nothing. With nothing to compare against, an `Origin` or `Referer` is refused | independent review F-1: an own origin that was missing or empty (a configuration value never set) turned the Origin and Referer check off, passing a cross-site `Origin` as `NoFacts` with only the token left, against the README. Making it configuration finds the mistake at start-up, parses the origin once instead of per request, and drops an argument from `from_headers` |
| D-108 | 2026-11-11 | `Reason::Forgotten` (severity 1) and `StoreError::Forgotten` for a one-time token the store cannot vouch for: issued before the store's memory began, or before records it dropped. Still refused | review F-2: `MemoryStore` reported these as `already_used` (severity 20), the reason detection treats as replay, so every deploy raised a burst of false replay alarms. The start margin itself stays: time alone cannot tell a token issued just after a restart from one used just before it when the clock steps back. `starting_at` with a persisted high-water mark avoids it, and the docs say so |
| D-109 | 2026-11-11 | `Origin`, `Referer`, and a per-request own origin are trimmed of surrounding spaces and tabs | review F-3: `Sec-Fetch-Site` was trimmed and the others were not, so a same-origin request from a browser without Fetch Metadata could be refused as `origin_mismatch` (severity 30) over stray whitespace from an adapter |
| D-110 | 2026-11-11 | A one-time token may go in a link only with `Referrer-Policy: no-referrer` on the landing page and a short `once_lifetime`; a session token never goes in a URL | review F-5: the docs recommended one-time `GET` links and also said never to put a token in a URL. A link opened without the bound session fails the MAC, is not consumed, and stays valid for the one-time lifetime in every log it reached |
| D-111 | 2026-11-11 | `PolicyOnly` keeps passing an unsafe request with `Sec-Fetch-Site: none` | review F-6: `none` means the user started the request; browsers do not send it on cross-site requests, Go's `net/http` cross-origin protection accepts it too, and `Strict` (the default) still requires the token. `PolicyOnly` is documented as for endpoints called only from modern browsers, never the default |
| D-112 | 2026-11-11 | The 16-byte tag compare stays in-crate (`ct_eq16`, D-050) with the timing test as its guard; a fast fixed-size constant-time compare is asked of crypt-io | review F-4: it rests on `black_box`, which the standard library calls best effort. crypt-io's `Tag::ct_eq` was 50 ns against about 1 ns here; the fix belongs in crypt-io, for this crate and cookie-net alike |
| D-113 | 2026-11-11 | The runtime tree keeps its seven third-party crates, all under crypt-io: `blake3` (the MAC) with `arrayvec`, `cfg-if`, `constant_time_eq`, `cpufeatures`; `subtle`; `zeroize`. csrf-sec's own dependencies are crypt-io and mod-rand only | asked by web-net's review. They are the recorded exception (audited cryptography through crypt-io). `zeroize` is the only one csrf-sec could drop alone, and without it secrets are no longer wiped reliably (this crate forbids `unsafe`, so it cannot write volatile wipes). Replacing the rest means in-house cryptography in crypt-io. Decided 2026-11-19: the exception stands. `blake3` is the reference implementation with tested SIMD paths, and `subtle` and `zeroize` exist so the compiler cannot undo a constant-time compare or a wipe; in-house versions would be less trustworthy for no gain beyond a shorter dependency list. Four of the seven come only with `blake3`. The tree stays pinned and is checked by `cargo audit` and `cargo deny` on every CI run |
| D-114 | 2026-11-29 | The tag comparison goes back to crypt-io's `Tag::ct_eq`, with the client's tag as the side copied into the `Tag` (the expected tag stays in a buffer that is wiped); MAC buffers are wiped with `crypt_io::wipe`. crypt-io floor 1.7 | crypt-io 1.7 compares a 16-byte tag in about 3.5 ns (it was 50 ns, D-050), so the in-crate compare and its `black_box`, which the standard library calls best effort, are no longer worth keeping (D-112). `crypt_io::wipe` writes through `zeroize`, a volatile write, where the old `fill` plus `black_box` was best effort; measured at the same cost. The key comparison in `same_key` stays in registers (D-074), off the request path |
| D-115 | 2026-12-09 | 1.0 goes through release candidates, starting with `1.0.0-rc.1` on the 0.11.1 source; the shared one-time store moves from the 1.0 checklist to additive 1.x work | the store needs a real multi-node deployment to test against, and nothing runs csrf-sec on several nodes yet. Holding 1.0 for it would hold the freeze on work that adds an adapter and changes no published item; the `NonceStore` contract it relies on is already tested with several nodes racing (`tests/cluster.rs`). A candidate lets the frozen API be used before the freeze; anything it turns up ships as another candidate |
| D-116 | 2026-12-09 | A fifth review, of the source changes since 0.10.0 (0.11.0 and 0.11.1): no forgery, no pass, no replay, no reachable panic; the findings were documentation, fixed in 1.0.0-rc.1 | `MemoryStore` docs and API.md still said tokens it cannot vouch for are refused as `already_used`, and the scoring advice left `forgotten` out of the benign reasons; both now say `forgotten`. `Reason::Forgotten` now says that outside a restart it means a clock stepped back, when a replay reads as it too (nothing passes; the reason stays, since the store cannot tell). `policy()` documents that `TokenOnly` needs an own origin for it (`r5_*` pins it). The comment on the tag compare no longer says the expected tag never leaves its buffer: crypt-io's compare reads it a word at a time through locals, registers in an optimized build; a wipe of those locals is asked of crypt-io |
| D-117 | 2026-12-21 | 1.0.0 ships on the 1.0.0-rc.1 source with only the version changed; the API is frozen until 2.0 and the token format for 1.x; 0.11.x gets security fixes until 2027-03-21 | 1.0.0-rc.1 ran in production behind web-net 0.16 and gatekeeper-io 0.10 from 2026-12-11 with nothing reported, the weekly mutation run stayed green, and James gave the go ("Ship 1.0.0"). With `src/` unchanged since rc.1, the rc.1 gate, timing and fuzz results stand |
| D-038 | 2026-10-21 | The nonce is drawn from the same `PadSource` as the pad, before it | one randomness seam for Tier 3 and `no_std`; the order is part of the documented format so the independent reimplementation test can rebuild a token exactly |
