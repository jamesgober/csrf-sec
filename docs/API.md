<h1 align="center">
    <img width="99" alt="Rust logo" src="https://raw.githubusercontent.com/jamesgober/rust-collection/72baabd71f00e14aa9184efcb16fa3deddda3a0a/assets/rust-logo.svg">
    <br><b>csrf-sec</b><br>
    <sub><sup>API REFERENCE</sup></sub>
</h1>
<div align="center">
    <sup>
        <a href="../README.md" title="Project Home"><b>HOME</b></a>
        <span>&nbsp;│&nbsp;</span>
        <a href="./README.md" title="Documentation"><b>DOCS</b></a>
        <span>&nbsp;│&nbsp;</span>
        <span>API</span>
        <span>&nbsp;│&nbsp;</span>
        <a href="./PERFORMANCE.md" title="Performance"><b>PERFORMANCE</b></a>
        <span>&nbsp;│&nbsp;</span>
        <a href="../CHANGELOG.md" title="Changelog"><b>CHANGELOG</b></a>
    </sup>
</div>
<br>

A task-oriented tour of the API, Tier 1 first. The rustdoc on [docs.rs](https://docs.rs/csrf-sec) is the item-by-item reference. Every `rust` example in this file is compiled and run as a doctest, so it matches the build; lines starting with `#` are setup hidden in rustdoc.

> **Status: `1.0.0-rc.1`, release candidate.** The API on this page is the 1.0 candidate; `1.0` will freeze it (additions only until `2.0`) and the token format, on the terms in the README. Every cost below is a measurement from [`PERFORMANCE.md`](./PERFORMANCE.md) (Linux, Ryzen 9 9950X3D) unless marked as an estimate.

- [Setup](#setup)
- [Tier 1: three calls](#tier-1-three-calls)
- [Tokens](#tokens)
- [Bindings: session, scope, previous session](#bindings-session-scope-previous-session)
- [Request policy (layer 1)](#request-policy-layer-1)
  - [`RequestFacts`](#requestfacts)
  - [The decision](#the-decision)
  - [Modes](#modes)
- [Keys, the builder, and rotation](#keys-the-builder-and-rotation)
- [One-time tokens](#one-time-tokens)
- [Tier 3: explicit time and randomness](#tier-3-explicit-time-and-randomness)
- [Verdicts and reasons](#verdicts-and-reasons)
- [Errors](#errors)
- [Writing an adapter](#writing-an-adapter)
- [Recipes](#recipes)
- [Constants](#constants)
- [Feature flags](#feature-flags)
- [Cookie guidance](#cookie-guidance)
- [Token format](#token-format)

## Setup

```toml
[dependencies]
csrf-sec = "1.0.0-rc.1"
```

`csrf-sec` has one job: decide whether a state-changing request came from your own page, for this session.

Examples here use readable literal keys such as `*b"an example key, 32 bytes long!!!"` for brevity. Those keys are public; a real key is 32 random bytes from a CSPRNG (or derived from a key-vault master), persisted. It never parses HTTP. Your adapter (a framework middleware, web-net, a web service) hands it plain values: the session id, the submitted token, and the request's origin facts.

## Tier 1: three calls

```rust
use csrf_sec::{Csrf, RequestFacts};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let key = Csrf::generate_key()?;
# let session_id = "session-1";
# let headers = std::collections::HashMap::from([("sec-fetch-site", "same-origin")]);

let csrf = Csrf::new(key, "https://example.com")?; // key: [u8; 32], stored (from Csrf::generate_key, once); this site's origin

// Rendering a page with a form:
let token = csrf.issue(session_id)?;            // 59 characters, different on every call
# let submitted = token.as_str();

// Handling the POST (token only):
csrf.verify(session_id, submitted)?;

// Handling the POST (recommended: request policy and token):
let facts = RequestFacts::from_headers("POST", |name| headers.get(name));
csrf.check(&facts, session_id, submitted)?;
# Ok(())
# }
```

| Call | Returns | Cost (measured) |
|---|---|---|
| `Csrf::generate_key()` | `Result<[u8; 32], Error>` | once, ever: store the key |
| `Csrf::new(key, own_origin)` | `Result<Csrf, Error>` | 238 ns, once per process |
| `RequestFacts::from_headers(method, lookup)` | `RequestFacts` | reads `Sec-Fetch-Site`, `Origin`, `Referer` |
| `csrf.issue(session)` | `Result<Token, Error>` | 172 ns; no allocation |
| `csrf.verify(session, token)` | `Verdict` = `Result<Verified, Rejected>` | 136 ns; no allocation, no lock |
| `csrf.check(&facts, session, token)` | `Verdict` | 151 ns (`_at`, `Origin` + token); a cross-site refusal 22 ns |

Tier 1 calls include a system clock read (and `issue` a pad from `OsRandom`); the `_at` calls are 20 to 55 ns faster (`verify_at` 115 ns against 136 ns, `issue_at` 116 ns against 172 ns). "No allocation" is also measured: a counting-allocator test (`tests/no_alloc.rs`) runs issue, verify, check, and every rejection path and asserts zero allocations, on Linux, macOS, and Windows.

`session` and `token` accept anything that is `AsRef<[u8]>`: `&str`, `String`, `&[u8]`, `Vec<u8>`, or a `&Token`. An empty token is reported as `Reason::Missing`; an empty session id can never verify a token (`Reason::Unverifiable`), because a token bound to nothing protects nothing. (Safe methods, and `PolicyOnly` mode without a one-time binding, do not look at the session id.)

`Csrf` is immutable, `Send + Sync`, and cheap to share behind an `Arc`. Nothing on the issue or verify path takes a lock or touches a shared counter.

## Tokens

```rust,ignore
pub struct Token { /* inline buffer, no heap */ }

impl Token {
    pub fn as_str(&self) -> &str;
    pub fn as_bytes(&self) -> &[u8];
}
// Deref<Target = str> (so `len()` is TOKEN_LEN (59) or ONCE_TOKEN_LEN (102)),
// AsRef<str>, AsRef<[u8]>, Display (the token text),
// Debug (redacted), Clone, From<Token> for String (feature `alloc`).
```

A `Token` is the masked text you put in a hidden form field (`FIELD_NAME`) or a request header (`HEADER_NAME`). Its alphabet is base64url (`A-Z a-z 0-9 - _`), so it is safe in HTML attributes, headers, URLs, and cookies without escaping.

```rust
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let csrf = csrf_sec::Csrf::new(*b"an example key, 32 bytes long!!!", "https://example.com")?;
# let session_id = "session-1";
let token = csrf.issue(session_id)?;
let html = format!(r#"<input type="hidden" name="{}" value="{}">"#, csrf_sec::FIELD_NAME, token);
# assert!(html.contains(token.as_str()));
assert_eq!(format!("{token:?}"), "Token(59 chars)");
# Ok(())
# }
```

Every call to `issue` returns a different string for the same session: the token is masked with fresh randomness each time, so a compression side channel (BREACH) cannot recover it from pages. All of them verify. `Token` does not implement `PartialEq`, so it cannot be compared in variable time by accident; `Debug` prints `Token(59 chars)`, never the value.

## Bindings: session, scope, previous session

Tier 2 calls take a `Binding`, which says what the token is bound to:

```rust,ignore
pub struct Binding<'a> { /* borrowed */ }

impl<'a> Binding<'a> {
    pub fn new<S: AsRef<[u8]> + ?Sized>(session: &'a S) -> Self;
    pub fn scope<S: AsRef<[u8]> + ?Sized>(self, scope: &'a S) -> Self;
    pub fn previous_session<S: AsRef<[u8]> + ?Sized>(self, previous: &'a S) -> Self;
    pub fn once(self, store: &'a dyn NonceStore) -> Self;
}

impl Csrf {
    pub fn issue_with(&self, binding: &Binding<'_>) -> Result<Token, Error>;
    pub fn verify_with<T: AsRef<[u8]>>(&self, binding: &Binding<'_>, token: T) -> Verdict;
    pub fn check_with<T: AsRef<[u8]>>(&self, facts: &RequestFacts<'_>, binding: &Binding<'_>, token: T) -> Verdict;
}
```

- **Session.** The value every token is bound to: your session id, or any per-session secret. It goes into the MAC and never into the token, so the token reveals nothing about the session. Bind to the pre-login (guest) session on login forms, and issue a new token after login (T2, login CSRF). Never bind to a user or account id, which outlives every session.
- **Scope.** Binds a token to one action, for high-value forms:

  ```rust
  # use csrf_sec::{Binding, Csrf, Reason};
  # fn main() -> Result<(), Box<dyn std::error::Error>> {
  # let csrf = Csrf::new(*b"an example key, 32 bytes long!!!", "https://example.com")?;
  # let session_id = "session-1";
  let change_email = Binding::new(session_id).scope("POST /account/email");
  let token = csrf.issue_with(&change_email)?;
  csrf.verify_with(&change_email, &token)?;

  let unscoped = csrf.issue(session_id)?;
  assert_eq!(csrf.verify_with(&change_email, &unscoped).unwrap_err().reason(), Reason::WrongScope);
  # Ok(())
  # }
  ```

  A token issued without a scope and presented to a scoped binding fails as `WrongScope`. A token issued for a different scope fails as `BadMac`: its scope is inside the MAC, so it cannot be told apart from a forgery. So does a token issued **with** a scope and checked against a binding **without** one: the scope is never written into the token, so a verifier that leaves it out cannot know there was one.
- **Previous session.** Your session layer rotates the session id at login. Tabs opened before the login still hold tokens for the old id; pass it here for the short window your gates keep it, and those tokens fail as `StaleSession` (benign, severity 1) instead of `BadMac` (forgery, severity 40). A token bound to the previous session never passes.

  ```rust
  # use csrf_sec::{Binding, Csrf, Reason};
  # fn main() -> Result<(), Box<dyn std::error::Error>> {
  # let csrf = Csrf::new(*b"an example key, 32 bytes long!!!", "https://example.com")?;
  let old_tab = csrf.issue("guest-session")?;
  let after_login = Binding::new("user-session").previous_session("guest-session");
  let refused = csrf.verify_with(&after_login, &old_tab).unwrap_err();
  assert_eq!(refused.reason(), Reason::StaleSession);
  # Ok(())
  # }
  ```
- **Once.** Makes the token one-time; see [One-time tokens](#one-time-tokens).

Cost of a scope or previous session: only failing tokens pay for the extra MACs used to tell the reasons apart, at most two extra keyed BLAKE3 calls (measured: a `bad_mac` with both tried takes 192 ns against 112 ns), so verify work stays fixed and bounded.

## Request policy (layer 1)

### `RequestFacts`

```rust,ignore
pub struct RequestFacts<'a> { /* borrowed */ }

impl<'a> RequestFacts<'a> {
    pub fn from_headers<M, V, F>(method: &M, header: F) -> Self
    where F: FnMut(&str) -> Option<&'a V>;                               // one call: asks for sec-fetch-site, origin, referer
    pub fn new<M: AsRef<[u8]> + ?Sized>(method: &M) -> Self;          // classifies the method; fill in the rest:
    pub fn fetch_site<V: AsRef<[u8]> + ?Sized>(self, value: &V) -> Self;     // Sec-Fetch-Site
    pub fn origin<V: AsRef<[u8]> + ?Sized>(self, value: &'a V) -> Self;      // Origin
    pub fn referer<V: AsRef<[u8]> + ?Sized>(self, value: &'a V) -> Self;     // Referer (full URL)
    pub fn own_origin<V: AsRef<[u8]> + ?Sized>(self, value: &'a V) -> Self;  // one Csrf, several sites: this request's site
    pub const fn method(&self) -> MethodClass;
}

#[non_exhaustive]
pub enum MethodClass { Safe, Unsafe }
impl MethodClass { pub const fn classify(method: &[u8]) -> MethodClass; }

```

`from_headers` covers the common case: it asks the lookup for each header by its lowercase name (HTTP names are case-insensitive, so the lookup should be too), and `None` means the request did not carry it. Without a lookup function, `new` and the setters do the same, one header at a time. The adapter fills only what the request carried. Values are raw header bytes, trimmed of surrounding spaces and tabs; nothing needs to be decoded first. An empty value counts as absent. The site's own origin is configuration (`Csrf::new(key, own_origin)` or `Builder::own_origin`), required in `Strict` and `PolicyOnly`; `RequestFacts::own_origin` overrides it per request for one `Csrf` serving several sites, and a value given there that is empty or malformed matches nothing.

- Methods are classified case-sensitively: exactly `GET`, `HEAD`, and `OPTIONS` are safe; everything else, including `get`, `TRACE`, and unknown methods, is unsafe. A handler that changes state must be reached only through an unsafe method (T13); csrf-sec cannot see your routes, so this is your router's contract.
- `Sec-Fetch-Site` values other than the four defined ones are treated as absent, never as same-origin. Surrounding spaces and tabs are ignored.

### The decision

```text
 safe method                                   -> pass (a one-time binding still checks its token)
 Sec-Fetch-Site: same-origin | none            -> pass
 Sec-Fetch-Site: same-site                     -> pass if allow_same_site, or Origin is allowlisted; else CrossSite
 Sec-Fetch-Site: cross-site                    -> pass if Origin is allowlisted; else CrossSite
 no Fetch Metadata, Origin present             -> own origin or allowlisted: pass; else OriginMismatch
 no Fetch Metadata, no Origin, Referer present -> its origin own or allowlisted: pass; else OriginMismatch
 nothing at all                                -> the token decides (Strict), Unverifiable (PolicyOnly)
```

Without Fetch Metadata, an origin is allowed when it equals the own origin or an origin added with `Builder::allow_origin`. The own origin is configured, and `build` refuses one that is empty or malformed (a trailing slash, a missing scheme), so there is always something to compare with; a per-request override that is empty or malformed matches nothing, so the request is refused rather than left to the token. With `Sec-Fetch-Site: same-site` or `cross-site`, only the allowlist counts: the browser has already said another site sent the request, so the site's own origin cannot vouch for it (and with no allowlist the refusal needs no parsing at all). Origins compare scheme and host ASCII case-insensitively, with default ports (`:80` for http and ws, `:443` for https and wss) normalized, anything that is not a well-formed serialized origin refused. A `Referer` with user information (`https://a@b/`) never matches. With nothing to compare against (only possible in `TokenOnly`, where `policy` is advisory), an `Origin` or `Referer` is refused, never left to the token. Values longer than 4 KiB never match. Cost (measured): 1.2 ns on `Sec-Fetch-Site`, 24 ns on a `Referer` match, 39 ns on an `Origin` match, 22 ns for a cross-site refusal; no allocation.

```rust
# use csrf_sec::{Csrf, OriginCheck, Reason, RequestFacts};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let csrf = Csrf::new(*b"an example key, 32 bytes long!!!", "https://example.com")?;
let attack = RequestFacts::new("POST")
    .fetch_site("cross-site")
    .origin("https://evil.example");
assert_eq!(csrf.policy(&attack).unwrap_err().reason(), Reason::CrossSite);

let old_browser = RequestFacts::new("POST").origin("https://example.com");
assert_eq!(csrf.policy(&old_browser)?, OriginCheck::Origin);

let old_attack = RequestFacts::new("POST").origin("https://evil.example");
assert_eq!(csrf.policy(&old_attack).unwrap_err().reason(), Reason::OriginMismatch);
# Ok(())
# }
```

`Csrf::policy(&facts) -> Result<OriginCheck, Rejected>` runs layer 1 alone, whatever the mode. `OriginCheck` says what it found:

| `OriginCheck` | Meaning |
|---|---|
| `NotRun` | the policy was not run (token-only calls, and unsafe requests in `TokenOnly` mode) |
| `SafeMethod` | `GET`, `HEAD`, `OPTIONS`: nothing to check |
| `FetchMetadata` | passed on `Sec-Fetch-Site` |
| `Origin` | passed on the `Origin` header |
| `Referer` | passed on the origin of the `Referer` header |
| `NoFacts` | the request carried no origin facts; the token decided |

### Modes

| Mode | An unsafe request passes when | Use |
|---|---|---|
| `Mode::Strict` (default) | layer 1 does not refuse **and** the token verifies | browsers, the normal case |
| `Mode::TokenOnly` | the token verifies | clients that send no browser headers |
| `Mode::PolicyOnly` | `Sec-Fetch-Site` was sent and layer 1 passes (and a one-time binding's token verifies) | endpoints called only from modern browsers, with no forms; never the default |

In `Strict`, layer 1 runs first and a refusal returns at once, before any token work. In every mode, safe methods pass without a token, except with a one-time binding, whose token is always checked and consumed.

## Keys, the builder, and rotation

```rust,ignore
pub struct KeyId(pub u8);

impl Csrf {
    pub fn builder() -> Builder;
    pub fn rotated(&self, id: KeyId, key: [u8; 32]) -> Result<Csrf, Error>;          // std
    pub fn rotated_at(&self, id: KeyId, key: [u8; 32], now: u64) -> Result<Csrf, Error>;
    pub fn signing_key(&self) -> KeyId;
    pub fn accepts(&self, id: KeyId) -> bool;                                          // std
    pub fn accepts_at(&self, id: KeyId, now: u64) -> bool;
    pub fn keys(&self) -> impl Iterator<Item = KeyInfo> + '_;                          // signing first
    pub fn key_fingerprint(&self, id: KeyId) -> Option<KeyFingerprint>;
    pub fn mode(&self) -> Mode;
    pub fn lifetime(&self) -> Duration;
    pub fn expires(&self) -> bool;                                                     // false after no_expiry
    pub fn once_lifetime(&self) -> Duration;
    pub fn skew(&self) -> Duration;
}

impl Builder {
    pub fn key(self, id: KeyId, key: [u8; 32]) -> Self;                     // signs and verifies
    pub fn accept(self, id: KeyId, key: [u8; 32]) -> Self;                  // verifies only
    pub fn retired(self, id: KeyId, key: [u8; 32], retire_at: u64) -> Self; // verifies while now < retire_at (unix seconds)
    pub fn lifetime(self, lifetime: Duration) -> Self;                      // default 12 hours
    pub fn no_expiry(self) -> Self;                                         // tokens live as long as their session
    pub fn once_lifetime(self, lifetime: Duration) -> Self;                 // default 1 hour or the lifetime if shorter; at most the lifetime unless no_expiry
    pub fn skew(self, skew: Duration) -> Self;                              // default 60 seconds
    pub fn mode(self, mode: Mode) -> Self;                                  // default Strict
    pub fn own_origin(self, origin: &str) -> Self;                          // this site; required in Strict and PolicyOnly
    pub fn allow_origin(self, origin: &str) -> Self;
    pub fn allow_same_site(self, allow: bool) -> Self;                      // default false; trusts every subdomain
    pub fn build(self) -> Result<Csrf, Error>;
}
```

```rust
use std::time::Duration;
use csrf_sec::{Csrf, KeyId, Mode};
# fn main() -> Result<(), csrf_sec::Error> {
# let (current_key, old_key) = (*b"current key, 32 bytes long!!!!!!", *b"previous key, 32 bytes long!!!!!");
# let retire_at = 1_900_000_000;

let csrf = Csrf::builder()
    .own_origin("https://example.com")
    .key(KeyId(3), current_key)
    .retired(KeyId(2), old_key, retire_at)
    .lifetime(Duration::from_secs(12 * 3600))
    .skew(Duration::from_secs(60))
    .mode(Mode::Strict)
    .allow_origin("https://example.com")
    .allow_same_site(false)
    .build()?;
# assert_eq!(csrf.signing_key(), KeyId(3));
# Ok(())
# }
```

- **Expiry is a choice.** By default a token expires twelve hours after it is issued (`lifetime`), which caps how long a leaked token is any use. `no_expiry()` makes a token live as long as the session id it is bound to, the per-session token OWASP describes: your session layer ends it, by rotating the session id at login and ending the session at logout. So the session value must be regenerated at login, never reissued after logout, and never a user or account id. The issue time is still checked against the skew (and a clock past 2156 plus the lifetime and skew is refused), a rotated-out key still stops verifying one `lifetime` (or the one-time lifetime, if longer) plus skew after rotation, and one-time tokens always expire; the default one-time lifetime is the same with or without expiry. The trade-off is that a token that leaks stays usable for the rest of its session.

  ```rust
  # use csrf_sec::{Csrf, KeyId};
  # fn main() -> Result<(), csrf_sec::Error> {
  let csrf = Csrf::builder()
      .own_origin("https://example.com")
      .key(KeyId(0), *b"an example key, 32 bytes long!!!")
      .no_expiry()
      .build()?;
  assert!(!csrf.expires());
  # Ok(())
  # }
  ```
- **Keys are 32 bytes and must be persisted** (or derived from a persisted master, for example a key-vault secret through HKDF). A key generated at boot makes every open form fail after a restart. `Csrf::generate_key()` (feature `std`) makes one from the operating system's generator: call it once, store the result, and load it at every start. Keys whose bytes are all equal (an unset buffer) are refused.
- csrf-sec never MACs with your key directly: it derives one subkey per key id and token kind (session and one-time) at construction, keeps only those, and wipes them when the `Csrf` is dropped. The key bytes handed to the builder are wiped when the builder is dropped, and the builder's key buffer is reserved for `MAX_KEYS` up front and never grows, so no reallocation leaves a heap copy behind. (Copies a move leaves on the stack, as with any Rust value, are out of reach of safe code.)
- **Rotation on one node:** `csrf.rotated(KeyId(4), new_key)?` returns a new `Csrf` that signs with key 4 and keeps the old signing key as retired for one token lifetime (or the one-time lifetime, if longer) plus skew from now, through the last second of the last token it could have signed. Swap it in; nobody is logged out and no open form fails. (With `no_expiry`, forms older than that fail as `unknown_key` and must be reloaded: rotation is what ends their tokens.) `rotated` reads the clock to set the retire time, and refuses with `Error::Clock` when the clock is outside 2020 to 2156; for an emergency rotation on a host whose clock is broken, build a new `Csrf` with the builder instead (`.key(new_id, new_key)`, leaving the compromised key out).
- **Rotation across a cluster, in two steps:** first deploy the new key everywhere with `.accept(id, key)` (verify only); once every node has it, make it the signing key with `.key(id, key)` and move the old one to `.retired(..)`. A node never receives a token signed with a key it does not know. On a node built with the accepted key, `rotated(id, same_key)` promotes it.
- Key ids are never reused while tokens signed under them can still be presented: the builder and `rotated` refuse an id still in use. Up to `MAX_KEYS` (16) keys at once.

```rust
# use csrf_sec::{Csrf, KeyId};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let csrf = Csrf::new(*b"first key, thirty-two bytes long", "https://example.com")?;
let token = csrf.issue("session-1")?;

let csrf = csrf.rotated(KeyId(1), *b"second key, 32 bytes long......!")?;
let passed = csrf.verify("session-1", &token)?;
assert!(passed.retired_key());            // still valid: signed by the retired key
assert_eq!(csrf.signing_key(), KeyId(1));
# Ok(())
# }
```

```rust,ignore
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyRole { Signing, Accepted, Retired { until: u64 } }   // until: unix seconds, exclusive

pub struct KeyInfo { /* private */ }                              // Clone, Copy, Debug, PartialEq, Eq, Hash
impl KeyInfo {
    pub const fn id(&self) -> KeyId;
    pub const fn role(&self) -> KeyRole;
    pub const fn fingerprint(&self) -> KeyFingerprint;
}

pub struct KeyFingerprint { /* private */ }                       // Clone, Copy, PartialEq, Eq, Hash; Display: 16 lowercase hex digits
impl KeyFingerprint {
    pub const fn as_bytes(&self) -> &[u8; 8];
}

pub struct KeyId(pub u8);                                         // Display: the number
```

**Inspecting the ring.** `keys()` lists every key (signing first) as a `KeyInfo`: its `id()`, its `role()` (`KeyRole::Signing`, `Accepted`, or `Retired { until }`), and a public `fingerprint()`. A `KeyFingerprint` is eight bytes of keyed BLAKE3 over a fixed label under the key's subkey: it reveals nothing about the key and cannot help forge a token, but two nodes holding the same key under the same id show the same fingerprint. Compare fingerprints across a cluster (`Display` is 16 hex digits) to catch a misdeployed ring before it shows up as a wave of `bad_mac` refusals.

```rust
# use csrf_sec::{Csrf, KeyId, KeyRole};
# fn main() -> Result<(), csrf_sec::Error> {
let node_a = Csrf::builder().own_origin("https://example.com").key(KeyId(1), *b"shared cluster key, 32 bytes!!!!").build()?;
let node_b = Csrf::builder().own_origin("https://example.com").key(KeyId(1), *b"shared cluster key, 32 bytes!!!!").build()?;
assert_eq!(node_a.key_fingerprint(KeyId(1)), node_b.key_fingerprint(KeyId(1)));

for key in node_a.keys() {
    assert_eq!(key.role(), KeyRole::Signing);
    println!("key {} fingerprint {}", key.id(), key.fingerprint());
}
# Ok(())
# }
```

## One-time tokens

For actions where a token must not be usable twice (a payment, deleting an account), bind a `NonceStore`:

```rust
use csrf_sec::{Binding, Csrf, MemoryStore, Reason};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let csrf = Csrf::new(*b"an example key, 32 bytes long!!!", "https://example.com")?;
# let session_id = "session-1";

let store = MemoryStore::new(100_000);      // at startup; shared by every request
# // This test runs inside the store's first minute, which MemoryStore refuses (see below).
# let store = MemoryStore::starting_at(100_000, 0);
let pay = Binding::new(session_id).scope("POST /pay").once(&store);

let token = csrf.issue_with(&pay)?;          // 102 characters; the store is not touched
# let submitted = token.as_str();
csrf.verify_with(&pay, submitted)?;          // passes once
let again = csrf.verify_with(&pay, submitted);
assert_eq!(again.unwrap_err().reason(), Reason::AlreadyUsed);
# Ok(())
# }
```

A one-time token is a signed token with a 128-bit random nonce inside the MAC (format version 2, its own subkey). Because the MAC already proves the token came from this key ring, the store does not need to know which tokens were issued: **it only records nonces when they are used**. Issuing never touches the store, so rendering a page costs no store write, and the store holds only tokens that were actually submitted.

**The MAC, lifetime, and scope are checked before the store is consulted**, so forged requests never reach it: they cannot burn a user's token and cannot load a shared store. A one-time binding always checks and consumes the token, whatever the method and the mode, so a one-time `GET` link (an email confirmation, say) is checked too.

```rust,ignore
pub trait NonceStore {
    fn consume(&self, use_: &NonceUse<'_>) -> Result<bool, StoreError>;
}

#[non_exhaustive]
pub struct NonceUse<'a> {
    pub session: &'a [u8],        // already proven by the MAC
    pub nonce: [u8; 16],          // random, generated at issue, never client-chosen
    pub issued_at: u64,           // unix seconds
    pub expires_at: u64,          // keep the record until at least this time: one-time lifetime plus skew
    pub now: u64,                 // the verifying node's time
}

#[non_exhaustive]
pub enum StoreError { Unavailable, Full, SessionLimit }

impl<'a> NonceUse<'a> {
    pub const fn new(session: &'a [u8], nonce: [u8; 16], issued_at: u64, expires_at: u64, now: u64) -> Self;
}

pub struct MemoryStore { /* feature `std` */ }
impl MemoryStore {
    pub fn new(capacity: usize) -> Self;                       // starts one minute ahead of the system clock
    pub fn starting_at(capacity: usize, started_at: u64) -> Self;
    pub fn with_session_limit(self, limit: u32) -> Self;       // default 64, at most capacity / 512
    pub fn session_limit(&self) -> u32;
    pub fn len(&self) -> usize;
    pub fn is_empty(&self) -> bool;
    pub fn purge_expired(&self, now: u64);
}
```

One-time tokens have their own lifetime: one hour by default, or the general lifetime if shorter (`Builder::once_lifetime`; never longer than the general lifetime unless `no_expiry` is set), so their records, and anything an abuser can do with them, last an hour and a minute rather than twelve hours.

**Nodes that share a store must use the same one-time lifetime.** The record's expiry is set by the node that consumed the token, from its own `once_lifetime`, and the token does not carry it. A node with a longer one-time lifetime would accept a token again after a shorter-lived node's record expired. Configure it once for the whole cluster, as you do the keys: set it explicitly and compare `once_lifetime()` across nodes, as you compare key fingerprints. To change it, switch every node at once, or accept that tokens used during the rollout may be presented once more to the nodes with the longer setting. (Upgrading from 0.8: see the 0.9.0 entry in `CHANGELOG.md`.)

The store contract: `consume` **atomically** records the nonce and returns `Ok(true)` only for its first use. `Ok(false)` (already recorded) refuses the request as `AlreadyUsed`; `Err(StoreError::Forgotten)` (the store cannot vouch that it was not used: the token predates the store's memory, or records it dropped) refuses it as `Forgotten`, which is benign; `Err(StoreError::SessionLimit)` refuses it as `TooManyUses`, and any other `Err` as `StoreUnavailable`. Two concurrent calls for one nonce must not both return `Ok(true)`: in a key-value store, set-if-absent with an expiry of `expires_at`.

`MemoryStore` serves one node and tests: 64 shards, each behind its own short-held lock, with all of one session's records in one shard. **Each session may hold at most 64 records at once** (`with_session_limit`), so one session, even an attacker's, cannot fill the store for everyone else; a session at its limit is refused (`TooManyUses`) until its records expire. Each shard holds at most `capacity / 64` (rounded up) records, and a session at most an eighth of a shard whatever its limit, but always at least one record (`session_limit()` reports the limit in force), so in a store of 512 records or more filling a shard takes at least eight sessions: **size the store at 512 times the session limit or more** (32,768 records, about 2 MB, for the default). When a shard or a session is full, expired records are dropped first; if none has expired, the use is refused at once, without scanning, rather than forgetting a used token: a full session as `TooManyUses`, a full shard as `StoreUnavailable`. A dropped record is remembered by its expiry: a later use expiring no later than a dropped record is refused as `Forgotten`, which never refuses a valid token on a clock that only moves forward, and stops a used token from passing again on a node whose clock stepped back after the purge. About 60 bytes per record [est.].

The per-session limit raises the cost of filling the store; it does not remove it. Many sessions (guest sessions are cheap), each using its quota within the one-time lifetime, can still fill a store, after which one-time actions fail closed for everyone until records expire. The shard is chosen by a keyed hash, so an attacker cannot aim at one user's shard. Rate-limit the issuing of one-time tokens per client or account (a gate's job), and alert on `too_many_uses`. Its memory lives in this process only: so that a restart cannot let a used token pass again, it refuses every token issued at or before its start, and `MemoryStore::new` starts one minute ahead of the clock, which also covers a clock that steps back by up to a minute across the restart. A page rendered in the store's first minute must be reloaded. Where the clock can step back further, persist a high-water mark and use `starting_at`. For a cluster, implement `NonceStore` over a store every node reaches (for example, the session store).

The smallest correct store, for tests only: it never forgets a nonce, so it grows with every use and is empty again after a restart. A real store expires records at `expires_at` and refuses tokens issued before it started, as `MemoryStore` does.

```rust
use std::{collections::HashSet, sync::Mutex};
use csrf_sec::{NonceStore, NonceUse, StoreError};

struct Simple(Mutex<HashSet<[u8; 16]>>);

impl NonceStore for Simple {
    fn consume(&self, use_: &NonceUse<'_>) -> Result<bool, StoreError> {
        let mut used = self.0.lock().map_err(|_| StoreError::Unavailable)?;
        Ok(used.insert(use_.nonce))
    }
}
```

Cost: one store call on a verify whose MAC passed, plus the normal verify; none on issue. One-time tokens are the one stateful feature; session tokens never touch a store.

## Tier 3: explicit time and randomness

The core works without `std` (it needs `alloc`). Time is passed in as unix seconds, and randomness comes from a `RandomSource` you supply:

```rust,ignore
pub trait RandomSource {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Error>;
}

impl<P: RandomSource + ?Sized> RandomSource for &mut P { /* forwards */ }

pub struct OsRandom;      // feature `std`: per-thread buffer refilled in bulk from the OS CSPRNG
impl OsRandom {
    pub fn refill() -> Result<(), Error>;   // discard this thread's buffered bytes and refill from the OS
}

impl Csrf {
    pub fn issue_at<P: RandomSource + ?Sized>(&self, binding: &Binding<'_>, now: u64, random: &mut P) -> Result<Token, Error>;
    pub fn verify_at(&self, binding: &Binding<'_>, token: &[u8], now: u64) -> Verdict;
    pub fn check_at(&self, facts: &RequestFacts<'_>, binding: &Binding<'_>, token: &[u8], now: u64) -> Verdict;
    pub fn policy(&self, facts: &RequestFacts<'_>) -> Result<OriginCheck, Rejected>;
}
```

```rust
# use csrf_sec::{Binding, Csrf, OsRandom, Reason};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let csrf = Csrf::new(*b"an example key, 32 bytes long!!!", "https://example.com")?;
let now = 1_800_000_000; // unix seconds, from your clock
let binding = Binding::new("session-1");
let token = csrf.issue_at(&binding, now, &mut OsRandom)?;
csrf.verify_at(&binding, token.as_bytes(), now + 60)?;

let much_later = now + 13 * 3600;          // past the 12-hour default lifetime
let refused = csrf.verify_at(&binding, token.as_bytes(), much_later).unwrap_err();
assert_eq!(refused.reason(), Reason::Expired);
# Ok(())
# }
```

A `RandomSource` must be a cryptographically secure generator. The pad travels with the token, but it must not be predictable before the response is built: a predictable pad lets a compression attack recover the token again. Tier 1 and Tier 2 use `OsRandom` and the system clock.

`OsRandom` keeps a 2 KiB buffer per thread, refilled in bulk from the OS generator through `mod-rand` (about 90 pads per system call), takes no lock, and wipes the buffer when the thread exits. A 22-byte pad costs 36 ns on Linux (measured; the kernel generator's throughput is the floor) and about 8 ns on Windows. After a `fork` without `exec`, parent and child would share the unused part of the buffer; `OsRandom::refill()` discards it.

## Verdicts and reasons

```rust,ignore
pub type Verdict = Result<Verified, Rejected>;

impl Verified {
    pub const fn key_id(&self) -> Option<KeyId>;      // None when no token was checked
    pub const fn retired_key(&self) -> bool;          // signed by a retired key (rotation in progress)
    pub const fn token_checked(&self) -> bool;
    pub const fn origin_check(&self) -> OriginCheck;
}

impl Rejected {
    pub const fn reason(&self) -> Reason;
    pub const fn severity(&self) -> u8;
}
impl From<Reason> for Rejected;     // so an adapter can refuse with its own reason: Err(Reason::Missing.into())
// Display ("request forgery check failed: bad_mac"), core::error::Error.
// Reason and StoreError implement Display (Reason prints as_str()); Builder implements Default.

impl Reason {
    pub const fn severity(self) -> u8;
    pub const fn as_str(self) -> &'static str;
}
```

| Reason | `as_str` | Most likely | Severity |
|---|---|---|---|
| `Missing` | `missing` | a client bug, or a forged form without a token | 5 |
| `Malformed` | `malformed` | tampering or truncation | 10 |
| `UnknownKey` | `unknown_key` | a very old token, or tampering | 5 |
| `BadMac` | `bad_mac` | forgery, or a binding unlike the one the token was issued for (another session; a scope left out or different) | 40 |
| `StaleSession` | `stale_session` | the user signed in again in another tab | 1 |
| `Expired` | `expired` | an old tab | 1 |
| `NotYetValid` | `not_yet_valid` | a node clock ahead by more than the skew | 5 |
| `WrongScope` | `wrong_scope` | an unscoped token presented to a scoped action | 20 |
| `CrossSite` | `cross_site` | layer 1: a cross-site unsafe request | 30 |
| `OriginMismatch` | `origin_mismatch` | layer 1: a foreign origin | 30 |
| `Unverifiable` | `unverifiable` | the check cannot run: no session id, or no Fetch Metadata in `PolicyOnly` | 5 |
| `AlreadyUsed` | `already_used` | a one-time token presented again | 20 |
| `Forgotten` | `forgotten` | the one-time store cannot vouch for this token: it restarted, or dropped records, after the token was issued (a deploy, say) | 1 |
| `StoreUnavailable` | `store_unavailable` | the one-time store could not answer | 5 |
| `TooManyUses` | `too_many_uses` | a session over its one-time store quota: typical of a script | 10 |

The reason is decided **after** the MAC: a forged token is never reported as expired, and an expired real token is never reported as forged. Reasons are for logs and scoring (sentinel-sec, bouncer-io); clients get a generic refusal (HTTP 403). A token signed by a retired key passes, with `retired_key()` set.

For detection layers: a forger controls the bytes before the MAC, so a forgery can choose to be reported as `malformed` (a wrong version byte or length), `unknown_key` (a key id the ring does not hold), or `missing`, all of low severity; only a forgery that reaches the MAC is `bad_mac`. Score the rate of non-benign refusals per session (everything except `expired`, `stale_session`, `forgotten`, and `already_used` on a double submit), not only `bad_mac`. Expect `forgotten` just after a restart or a deploy; a run of it at any other time means a node's clock stepped back, and some of those tokens may be replays that the store could no longer tell apart.

```rust
# use csrf_sec::{Csrf, Reason};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let csrf = Csrf::new(*b"an example key, 32 bytes long!!!", "https://example.com")?;
# let token = csrf.issue("session-1")?;
match csrf.verify("session-2", &token) {
    Ok(_) => unreachable!(),
    Err(refused) => {
        assert_eq!(refused.reason(), Reason::BadMac);
        assert_eq!(refused.severity(), 40);
        assert_eq!(refused.to_string(), "request forgery check failed: bad_mac");
    }
}
# Ok(())
# }
```

## Errors

```rust,ignore
#[non_exhaustive]
pub enum Error {
    WeakKey(KeyId),          // key bytes all equal
    DuplicateKeyId(KeyId),   // id still in use in the ring
    NoSigningKey,            // builder without .key(..)
    MultipleSigningKeys,     // .key(..) given twice
    TooManyKeys,             // more than MAX_KEYS
    InvalidLifetime,         // under 1 second, over u32::MAX seconds, or a one-time lifetime over the lifetime (unless no_expiry)
    InvalidSkew,             // longer than the lifetime
    InvalidOrigin,           // own or allowed origin is empty, not a serialized origin, or "null"
    MissingOrigin,           // Strict or PolicyOnly without own_origin
    InvalidRetireTime,       // a retire time past 2156 plus the longest token lifetime and skew (milliseconds where seconds were meant)
    EmptySession,            // issue with an empty session id
    Clock,                   // clock outside 2020-01-01 .. 2156-02-07
    Random,                  // the CSPRNG failed; no token is issued
}
// Display (says what to do), core::error::Error, Clone, Copy, PartialEq, Eq.
```

`issue` is fallible on purpose: if randomness or the clock fails, no token is minted (fail closed) and nothing panics.

```rust
# use csrf_sec::{Csrf, Error, KeyId};
assert_eq!(Csrf::new([0u8; 32], "https://example.com").unwrap_err(), Error::WeakKey(KeyId(0)));
assert_eq!(Csrf::builder().own_origin("https://example.com").build().unwrap_err(), Error::NoSigningKey);
```

## Writing an adapter

An adapter is the few lines that connect csrf-sec to your HTTP stack. `examples/server.rs` is a complete one with no dependencies: run it with `cargo run --example server`, open the page, submit the form, then try the "attacker" page on the second port and watch the refusals on the console.

**Per request, hand over:**

| Value | From | Notes |
|---|---|---|
| method | the request line | exactly as received; csrf-sec classifies it |
| `Sec-Fetch-Site` | request header | raw value; absent means `""` |
| `Origin` | request header | raw value; absent means `""` |
| `Referer` | request header | raw value; only its origin is used |
| own origin | your configuration, once: `Csrf::new(key, own_origin)` | `https://example.com`; prefer configuration to rebuilding it from `Host`, which a proxy may rewrite. Never take it from `X-Forwarded-Host` or `Forwarded` unless every path to the app goes through a proxy that strips or overwrites the client's copy |
| session id | your session layer | the guest session before login, the user session after |
| token | the `FIELD_NAME` form field, or the `HEADER_NAME` header for `fetch` | absent means `""` (refused as `missing`) |

```rust
# use csrf_sec::{Csrf, RequestFacts};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let csrf = Csrf::new(*b"an example key, 32 bytes long!!!", "https://example.com")?;
# let header = |name: &str| match name { "sec-fetch-site" => Some("same-origin"), "origin" => Some("https://example.com"), _ => None };
# let (method, session_id) = ("POST", "session-1");
# let token = csrf.issue(session_id)?;
# let form_field = token.as_str();
// `header` looks a request header up by its lowercase name, case-insensitively.
let facts = RequestFacts::from_headers(method, header);

match csrf.check(&facts, session_id, form_field) {
    Ok(_) => { /* run the handler */ }
    Err(refused) => {
        // Log the reason and severity; send the client a plain 403.
        eprintln!("csrf: {} (severity {})", refused.reason(), refused.severity());
    }
}
# Ok(())
# }
```

**Checklist:**

- Call `check` on every route reachable by an unsafe method, including login and logout. Never let a `GET` change state: csrf-sec passes safe methods by design.
- If your framework supports method overrides (`X-HTTP-Method-Override`, a `_method` field), pass the effective method after the override, and never allow an override that turns a safe method into an unsafe one: a `GET` overridden to `DELETE` would otherwise reach the handler as a request csrf-sec passed as safe.
- Use `check`, not `policy` alone, as the gate: `policy` returns `Ok(NoFacts)` for a request that carried nothing to judge.
- If the token is in a body you read only after the origin check, run `policy` first, read the body, then `verify` with the token. For an unsafe method and a plain binding this gives exactly what `check` gives in `Strict` (a property test holds it to that); a one-time binding still needs `check` on safe methods too.
- When two layers check the same request (a framework's CSRF step and a gate's own login check, say), they must use the same binding, scope included. A token issued with a scope and checked without one fails as `bad_mac`, which reads as a forgery. Either issue the token with the binding the outer layer uses, or leave the route out of the outer check and let the inner one own it.
- Issue a new token after login (the session id changes), and pass the old session id as `previous_session` for the short window your session layer keeps it.
- Pages that carry a token must never be stored in a shared cache: send `Cache-Control: private, no-store` (or at least `private`). A cached page served to someone else hands them a token for the first user's session.
- Never put a session token in a URL. Query strings end up in logs, browser history, and `Referer` headers. The one exception is a one-time token in a link (an email confirmation): send `Referrer-Policy: no-referrer` on the page it lands on, and keep `once_lifetime` short, since a link opened without the bound session fails the MAC, is not consumed, and stays valid for that lifetime wherever it was logged.
- If a response differs by `Sec-Fetch-Site` or `Origin` (a refusal, say, where the same URL otherwise succeeds), send `Vary: Sec-Fetch-Site, Origin` so no cache serves one variant for the other.
- Trust forwarded headers (`X-Forwarded-Host`, `X-Forwarded-Proto`, `Forwarded`) only from a proxy that strips the client's copies, on every ingress path, including direct access to the app server. Better: configure the own origin.
- Leave `allow_same_site` off unless you control every subdomain of the registrable domain; a subdomain taken over by an attacker is then same-site. List the sibling origins you mean with `allow_origin` instead.
- Serve the site only over HTTPS, with HSTS, so no request (and no token) crosses the network in clear text.
- Refuse with a generic 403. Keep the reason in your logs (`reason().as_str()`, `severity()`), never in the response.
- Give the session cookie `SameSite=Lax` (or `Strict`), `Secure`, `HttpOnly`, and the `__Host-` prefix.
- Share one `Csrf` per process (`Arc<Csrf>`). On rotation, build the new value and swap it in; requests in flight keep the one they started with.
- Load the key from persistent storage. In a cluster, stage a new key with `accept` on every node before any node signs with it, and compare `key_fingerprint` (and `once_lifetime`) across nodes.

**Real browsers.** The example was checked in a Chromium-based browser: a same-origin form post arrives with `Sec-Fetch-Site: same-origin` and passes on Fetch Metadata; the same post from another site (`127.0.0.1:7879` to `localhost:7878`) arrives with `Sec-Fetch-Site: cross-site` and is refused as `cross_site`; from a sibling origin on the same site (`localhost:7879`) it arrives with `same-site` and is refused unless `allow_same_site` is set.

## Recipes

### No server-side session

An API or site without sessions can still bind tokens to the browser: set a random, `__Host-` prefixed cookie once (at least 128 bits from a CSPRNG), and use its value as the session id. This is the signed double-submit pattern, with the cookie value inside the MAC instead of compared to the token. The `__Host-` prefix is required, not optional: it is what stops a sibling subdomain from planting a cookie value of the attacker's choosing, for which the attacker could fetch a valid token. In `Strict` mode the request policy refuses the cross-site post as well; in `TokenOnly` mode the prefix is the only defence against a planted cookie.

```rust
# use csrf_sec::{Csrf, OsRandom, RandomSource};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let csrf = Csrf::new(*b"an example key, 32 bytes long!!!", "https://example.com")?;
let mut seed = [0u8; 32];
OsRandom.fill(&mut seed)?;                                  // any CSPRNG works
let cookie_value: String = seed.iter().map(|b| format!("{b:02x}")).collect();
// Set-Cookie: __Host-csrf=<cookie_value>; Secure; HttpOnly; SameSite=Lax; Path=/

let token = csrf.issue(&cookie_value)?;                   // bind to the cookie value
csrf.verify(&cookie_value, &token)?;
# Ok(())
# }
```

### Try a stricter policy before enforcing it

Build a second `Csrf` with the candidate settings (`Strict` instead of `TokenOnly`, a shorter allowlist) and the same keys, run it next to the enforcing one, and log where they disagree. Only the enforcing verdict decides the request.

```rust
use csrf_sec::{Binding, Csrf, KeyId, Mode, RequestFacts};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let key = *b"an example key, 32 bytes long!!!";
let enforcing = Csrf::builder().own_origin("https://example.com").key(KeyId(0), key).mode(Mode::TokenOnly).build()?;
let candidate = Csrf::builder().own_origin("https://example.com").key(KeyId(0), key).mode(Mode::Strict).build()?;

# let token = enforcing.issue("session-1")?;
let facts = RequestFacts::new("POST").origin("https://evil.example");
let binding = Binding::new("session-1");
let verdict = enforcing.check_with(&facts, &binding, &token);
let would_be = candidate.check_with(&facts, &binding, &token);
if verdict.is_ok() != would_be.is_ok() {
    // log: the candidate would refuse (or pass) this request, and why
}
assert!(verdict.is_ok() && would_be.is_err());
# Ok(())
# }
```

### Revoke every token of a session without changing its id

Bind to the session id plus a generation counter your session layer bumps on a password or privilege change. Every outstanding token of that session then fails as `BadMac`.

```rust
# use csrf_sec::Csrf;
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let csrf = Csrf::new(*b"an example key, 32 bytes long!!!", "https://example.com")?;
# let (session_id, generation) = ("session-1", 7u64);
let bound = format!("{session_id}:{generation}");
let token = csrf.issue(&bound)?;
assert!(csrf.verify(format!("{session_id}:{}", generation + 1), &token).is_err());
# Ok(())
# }
```

### Several tenants on one key ring

Session ids are normally unique across tenants, which already keeps tokens apart. If they might collide, prefix the scope (or the session id) with the tenant, or give each tenant its own key id. Prefixing costs nothing: the MAC input is length-prefixed, so `("a", "b:c")` and `("a:b", "c")` stay distinct.

### Single-page applications

Render the token into the page (`<meta name="csrf-token" content="...">`, through the template engine's attribute encoder) and send it in the `HEADER_NAME` header (`x-csrf-token`) on the unsafe requests your own application makes. The adapter reads the header instead of a form field; nothing else changes. Requests made with `fetch` carry `Sec-Fetch-Site` and `Origin` like forms do.

Attach the token only to your own origin. Decide from the resolved request URL (`new URL(input, location.href).origin === location.origin`), not from the method or a base-URL prefix, and never by patching `fetch` or `XMLHttpRequest` globally: a token sent to a third-party API, or to an origin a permissive CORS policy lets read it, is a leaked token. Use your HTTP client's own CSRF support where it exists (Angular's `HttpClient` XSRF support, Axios's same-origin default), configured with the header name above.

Tokens do not stop client-side CSRF: script on your own page that builds a request from attacker-controlled input (the URL fragment, `window.name`, `postMessage` data) sends your token with it. Never let such input choose the method, the endpoint, or the body of a state-changing request; map it to a fixed list of allowed actions instead.

### Logging and detection

Log `reason().as_str()` and `severity()` on every refusal, and `key_id()` on passes, never the token or the session id. A rising rate of `bad_mac`, `cross_site`, or `origin_mismatch` for one session is a strong sign of an active attack on that user; feed the reason and severity to your detection layer (sentinel-sec, bouncer-io). `stale_session` and `expired` are benign; `retired_key()` on a pass means a rotation is in progress.

## Constants

| Constant | Value | Meaning |
|---|---|---|
| `VERSION` | `env!("CARGO_PKG_VERSION")` | crate version |
| `TOKEN_LEN` | 59 | session token text length |
| `ONCE_TOKEN_LEN` | 102 | one-time token text length |
| `NONCE_LEN` | 16 | one-time token nonce length in bytes |
| `KEY_LEN` | 32 | key length in bytes |
| `MAX_KEYS` | 16 | keys a ring holds at once |
| `FIELD_NAME` | `"csrf_token"` | suggested hidden form field name |
| `HEADER_NAME` | `"x-csrf-token"` | suggested request header name |
| `DEFAULT_LIFETIME` | 12 hours | token lifetime |
| `DEFAULT_SKEW` | 60 seconds | tolerated clock difference between nodes |
| `DEFAULT_ONCE_LIFETIME` | 1 hour | one-time token lifetime (or the lifetime, if shorter) |

## Feature flags

| Feature | Default | Adds |
|---|---|---|
| `std` | yes | Tier 1 and Tier 2 calls (system clock, `OsRandom`), `rotated`, `accepts`, `MemoryStore`; implies `alloc` |
| `alloc` | via `std` | `From<Token> for String` |

With `default-features = false` the crate is `no_std` and needs an allocator (crypt-io does); the `_at` calls, `policy`, `rotated_at`, `accepts_at`, `keys`, and `key_fingerprint` are available, and the verify path still allocates nothing. CI builds this configuration for `thumbv7em-none-eabi`, a target with no standard library at all; `examples/tier3.rs` shows the surface.

## Cookie guidance

csrf-sec does not set cookies; cookie-net does. For the session cookie that tokens are bound to:

- `__Host-` prefix (forces `Secure`, `Path=/`, and no `Domain`, so a sibling subdomain cannot plant or overwrite it),
- `SameSite=Lax` (or `Strict` where cross-site links into signed-in pages are not needed),
- `Secure` and `HttpOnly`.

Tokens are not compared to a cookie, so a tossed cookie cannot make a token from one session pass in another. But if an attacker can plant the session cookie itself, they can plant a session they hold a token for; the `__Host-` prefix (which a subdomain cannot set) is the defence against that, and in `Strict` mode the request policy refuses the cross-site post too (T7).

## Token format

Unchanged since 0.4 (version 2 was added then); `1.0` freezes it for the 1.x line. Little-endian integers throughout.

```text
 raw session token (22 bytes):   version=1 (1) | key id (1) | issued at (4) | tag (16)
 raw one-time token (38 bytes):  version=2 (1) | key id (1) | issued at (4) | nonce (16) | tag (16)
 issued at:                      seconds since 2020-01-01T00:00:00Z

 MAC input:  version | key id | issued at | [nonce] | varint(len session) | varint(len scope) | session | scope
 tag:        first 16 bytes of keyed BLAKE3(subkey, MAC input)
 subkey:     keyed BLAKE3(application key, label | key id), derived once
 labels:     "csrf-sec/v1 session-token mac key", "csrf-sec/v1 one-time-token mac key"

 masked:     pad (len raw) | raw XOR pad           pad: fresh CSPRNG bytes per issue
 text:       base64url, no padding, canonical      59 or 102 characters
 one-time:   the nonce is drawn from the RandomSource before the pad
```

Lengths are LEB128 varints, so the encoding is canonical for any length and short inputs (a 43-character session id with no scope) fit in one 64-byte BLAKE3 block. Decoding is constant time and accepts only canonical text: any change to any character of a token makes it fail. `tests/tokens.rs` and `tests/once.rs` rebuild both formats from this description with crypt-io directly and compare them byte for byte with what the crate issues. Fixed vectors for both layouts are in [`TEST_VECTORS.md`](./TEST_VECTORS.md), and an independent implementation in Python, with its own BLAKE3, rebuilds them in CI.
