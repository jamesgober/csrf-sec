<h1 align="center">
    <img width="99" alt="Rust logo" src="https://raw.githubusercontent.com/jamesgober/rust-collection/72baabd71f00e14aa9184efcb16fa3deddda3a0a/assets/rust-logo.svg">
    <br>
    <b>csrf-sec</b>
    <br>
    <sub>
        <sup>REQUEST-FORGERY PROTECTION</sup>
    </sub>
</h1>

<p align="center">
    <a href="https://crates.io/crates/csrf-sec"><img src="https://img.shields.io/crates/v/csrf-sec.svg" alt="Crates.io"></a>
    <a href="https://crates.io/crates/csrf-sec" alt="Download"><img alt="Crates.io Downloads" src="https://img.shields.io/crates/d/csrf-sec?color=%230099ff"></a>
    <a href="https://docs.rs/csrf-sec"><img src="https://docs.rs/csrf-sec/badge.svg" alt="Documentation"></a>
    <a href="https://github.com/jamesgober/csrf-sec/actions"><img alt="GitHub CI" src="https://github.com/jamesgober/csrf-sec/actions/workflows/ci.yml/badge.svg"></a>
    <a href="https://github.com/rust-lang/rfcs/blob/master/text/2495-min-rust-version.md"><img alt="MSRV" src="https://img.shields.io/badge/MSRV-1.85%2B-blue"></a>
    <a href="#license"><img src="https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue.svg" alt="License"></a>
</p>

<p align="center">
    <b>CSRF protection for any Rust web stack.</b>
    <br>
    <i>An origin policy and a session-bound token, checked in one call.</i>
</p>

<br>

<p>
    <strong>csrf-sec</strong> answers one question for every state-changing request: did this request come from our own page, for this session? It answers with independent checks, so one failing defence does not open the door: a request origin policy over the browser's Fetch Metadata and <code>Origin</code> headers, a signed token bound to the session and masked differently on every response, and cookie guidance for the session cookie.
</p>

<p>
    It is protocol-free and stateless: adapters hand it plain values, and any node holding the key ring verifies any token, with nothing to store or replicate. Issuing and verifying allocate nothing and take no lock; a one-time token adds one call to the store you give it.
</p>

<p>
    <code>#![forbid(unsafe_code)]</code>, a <code>no_std</code> core (with <code>alloc</code>), and no async runtime.
</p>

---

## Features

### **Defences**
- **Request origin policy** - `Sec-Fetch-Site: cross-site` on an unsafe request is refused unless its origin is allowlisted; without Fetch Metadata, `Origin` (then `Referer`) must match the site's own origin, which is configuration, checked at start-up.
- **Signed, session-bound tokens** - keyed BLAKE3 over the session id (and optionally one action), a 128-bit tag compared in constant time; the session id never appears in the token.
- **Per-response masking** - every page shows different token text from a fresh random pad, all of it valid, so compressed pages give nothing away.
- **One-time tokens** for high-value actions, through a `NonceStore` you choose. The MAC is checked first, so a forged request can neither burn a user's token nor load a shared store.

### **Operations**
- **Three API tiers** - Tier 1: `Csrf::new`, `issue`, `check`. Tier 2: a `Binding` (scope, previous session) and a builder. Tier 3: explicit time and randomness, no `std` required.
- **Rotation that logs nobody out** - signing, accepted (staged), and retired keys; two-step rotation for clusters; public key fingerprints to confirm every node holds the same ring.
- **Accurate reasons** - a forged token is never reported as expired, and an expired real token never as forged. Each refusal carries a reason (`bad_mac`, `cross_site`, `expired`, ...) and a severity hint for logs and detection.
- **Expiry is your choice** - twelve hours by default; `no_expiry()` makes a token live as long as its session.

### **Reliability & Safety**
- **Fail closed** - if the clock or the random generator fails, no token is issued; nothing panics.
- **Zero allocation** on issue, verify, check, and every rejection path, asserted by a counting-allocator test on Linux, macOS, and Windows.
- **Attacked, not just tested** - each of the fifteen threats in the plan has a test that plays the attacker; fuzz targets assert that nothing forged verifies; Welch t-tests show the tag comparison and the decoder take the same time whatever the data; mutation testing shows every change to the code is caught.
- **Few dependencies** - `crypt-io` for keyed BLAKE3 and wiping, `mod-rand` for randomness.

---

## **Why csrf-sec?**

### **Two defences, one call**
`check` runs the origin policy and the token together. A browser that sends Fetch Metadata is judged in about a nanosecond; the token still has to verify, so a proxy that strips headers does not open the door.

### **Stateless across a cluster**
Any node with the key ring verifies any session token. There is no shared store, no replication, and no bottleneck; only one-time tokens use a store.

### **Faster than the alternative**

| Per request | csrf-sec | `csrf` 0.5 HMAC | `csrf` 0.5 AES-GCM | `csrf` 0.5 ChaCha20 |
|---|---|---|---|---|
| issue | **165 ns** | 530 ns | 1.11 µs | 3.34 µs |
| verify | **141 ns** | 430 ns | 407 ns | 2.46 µs |

Measured on the same machine and harness (`dev/bench-compare`). csrf-sec is also session-bound, masked per response, allocation-free, and never puts token values into errors; `csrf` 0.5 is none of those (details in `docs/PERFORMANCE.md`).

### **Checked in real browsers**
`examples/server.rs` is a complete adapter with no dependencies: run it and watch a real browser's cross-site post get refused.

---

<br>

## Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
csrf-sec = "1.0.0-rc.1"

# Without std (explicit time and randomness):
csrf-sec = { version = "1.0.0-rc.1", default-features = false }
```

**Feature recommendations**:
- **Most applications**: the default features (`std`: the system clock, OS randomness, and the Tier 1 and Tier 2 calls).
- **`no_std` targets**: `default-features = false`, then the `_at` calls with your own clock and `RandomSource`.

---

<br>

## Quick Start

```rust
use std::collections::HashMap;
use csrf_sec::{Csrf, Error, RequestFacts};

// Once, ever: `Csrf::generate_key()?`, then store the key (a secrets manager, a vault).
// At every start, with the stored key (never one generated at boot):
fn protection(key: [u8; 32]) -> Result<Csrf, Error> {
    Csrf::new(key, "https://example.com")
}

// Rendering a form: 59 characters, different on every call.
fn form_token(csrf: &Csrf, session_id: &str) -> Result<String, Error> {
    Ok(csrf.issue(session_id)?.as_str().to_owned())
}

// Handling the POST: request policy and token. `false`: send a generic 403.
// `headers` holds the request's headers by lowercase name.
fn allowed(csrf: &Csrf, session_id: &str, headers: &HashMap<&str, &str>, submitted: &str) -> bool {
    let facts = RequestFacts::from_headers("POST", |name| headers.get(name));
    csrf.check(&facts, session_id, submitted).is_ok()
}
```

A refusal carries a reason and a severity hint for your logs and detection layer; the client gets a plain 403.

### **How it works**

| Layer | Stops | Cost (measured) |
|---|---|---|
| **Request origin policy.** Script cannot forge `Sec-Fetch-Site`, `Origin`, or `Referer`. | cross-site form posts, `Origin: null` tricks, top-level cross-site POST navigation | 1.2 ns on Fetch Metadata, 24 to 39 ns on `Origin` and `Referer` |
| **Signed, session-bound token.** | forged and replayed-across-session tokens, tokens taken from another form | verify 115 ns, issue 116 ns |
| **Per-response masking.** | BREACH-style recovery from compressed pages | 36 ns per pad on Linux, 8 ns on Windows |
| **Cookie guidance.** `__Host-` prefix, `SameSite=Lax`, `Secure`, `HttpOnly` on the session cookie, applied by your cookie layer. Tokens are never compared to a cookie. | a sibling subdomain planting a session cookie (the prefix, not the MAC, stops this) | none |

Measured on Linux (Ryzen 9 9950X3D); the method and every number are in [`docs/PERFORMANCE.md`](./docs/PERFORMANCE.md).

### **What it does not stop**

Cross-site scripting defeats every CSRF defence, because script on the page can read the token; that is stopped by output encoding and a content security policy. Client-side CSRF, where your own script builds a request from attacker-controlled input (the URL fragment, `postMessage` data) and sends your token with it, is stopped only by never letting such input pick the method, endpoint, or body ([docs](./docs/API.md#single-page-applications)). Clickjacking is stopped by `frame-ancestors`. csrf-sec does not parse HTTP, manage sessions, or set cookies.

<br>

## **Status: Release Candidate**

**Current Version:** `1.0.0-rc.1`, the first 1.0 release candidate. `0.11.1` is the last 0.x release.
**Target:** `1.0.0`, once this candidate has been in use for a while and the checks in [`dev/ROADMAP.md`](./dev/ROADMAP.md) pass on the final commit.

**What's complete**:
- **Origin policy and tokens** - Fetch Metadata, `Origin` and `Referer`, session-bound and scoped tokens, masking.
- **One-time tokens** - the `NonceStore` contract, an in-memory store with per-session quotas, and a test that holds shared stores to the cluster rules.
- **Rotation** - staged and retired keys, fingerprints.
- **Verification** - attack tests per threat, fuzzing, timing tests, mutation testing, token vectors checked by an independent implementation, and the design checked point by point against OWASP's CSRF guidance.

**What's left for v1.0.0**:
- Time in use on this candidate. Anything it turns up ships as another candidate first.
- Benchmarks, timing runs, and fuzzing repeated on the final commit if the source changes.

**Later in 1.x** (additive): an adapter for a one-time store that several nodes share. The `NonceStore` contract it needs is already tested with several nodes racing.

**Note on API stability**: this candidate is the API and token format that `1.0` freezes until `2.0`. A later candidate changes them only to fix a real problem, with a migration note in `CHANGELOG.md`.

---

## **Documentation & Resources**

### **Documentation**
- **[Documentation Index](docs/README.md)** - where each document is
- **[API Reference](docs/API.md)** - the API by task, an adapter guide, and recipes, every example compiled as a test
- **[Performance](docs/PERFORMANCE.md)** - the cost of every call and rejection, and the comparison with the `csrf` crate
- **[Test Vectors](docs/TEST_VECTORS.md)** - fixed tokens for both layouts, for checking another implementation of the format
- **[Security Policy](SECURITY.md)** - how to report a vulnerability privately

### **External Resources**
- **[API Documentation](https://docs.rs/csrf-sec)** - the rustdoc
- **[Crate Registry](https://crates.io/crates/csrf-sec)** - releases
- **[Examples Directory](examples/)** - from three calls to a complete adapter
- **[Benchmarks](benches/)** - issue, verify, check, and every rejection

### **Getting Started Guides**
- **[Protect a form](examples/basic.rs)** - Tier 1 in three calls
- **[Scopes and rotation](examples/rotation.rs)** - scoped tokens, the stale-session window, and key rotation
- **[A complete adapter](examples/server.rs)** - a small HTTP server and an attacker page on a second origin
- **[Without std](examples/tier3.rs)** - explicit time and randomness

### **Common Use Cases**
- **Server-rendered forms**: `issue` into a hidden field (`FIELD_NAME`), `check` on the post.
- **Single-page applications**: the token in a header (`HEADER_NAME`), `check` on every unsafe request.
- **Login and sign-up forms**: a token bound to the pre-session (a guest session), checked before the session id changes; `previous_session` accepts tokens from tabs opened before the login.
- **High-value actions**: a one-time token through `once(&store)`.

---

### **Troubleshooting**

<details>
  <summary><b>The build fails with <code>MissingOrigin</code>?</b></summary>
    <p>The <code>Strict</code> and <code>PolicyOnly</code> modes compare each request's <code>Origin</code> with the site's own origin, so they need one: <code>Csrf::new(key, "https://example.com")</code>, or <code>Builder::own_origin</code>. It is a serialized origin: scheme, host, and a port if it is not the default, with no path and no trailing slash.</p>
</details>

<details>
  <summary><b>Every post is refused as <code>origin_mismatch</code>?</b></summary>
    <p>The configured origin does not match what the browser sends. Behind a proxy or on a non-default port, configure the origin the browser sees (<code>https://example.com:8443</code>), not the one the server listens on. Other origins that may post (a separate front end) go in <code>Builder::allow_origin</code>.</p>
</details>

<details>
  <summary><b>One-time tokens fail as <code>forgotten</code> after a deploy?</b></summary>
    <p>The in-memory store cannot vouch for tokens issued before it started, so it refuses them as <code>forgotten</code>, a benign reason: issue a fresh token. <code>MemoryStore::starting_at</code> with a persisted high-water mark avoids the one-minute start margin.</p>
</details>

<details>
  <summary><b>A token works on the form but fails as <code>bad_mac</code> in the handler?</b></summary>
    <p>The token was issued for a scope or session the check does not use. A scoped token must be checked with the same scope, and a token issued before login needs <code>previous_session</code> to verify after it.</p>
</details>

---

### **Version Compatibility**
- **Rust**: 1.85+ (edition 2024); raising the MSRV is a minor release, never a patch
- **Edition**: 2024
- **MSRV Policy**: once `v1.0.0` ships, the MSRV stays within the last 12 stable Rust releases
- **API Stability**: pre-1.0. Within 1.x, only additions: enums marked `#[non_exhaustive]` (`Reason`, `Error`, `StoreError`, `OriginCheck`, `KeyRole`, `Mode`, `MethodClass`) may gain variants, so match them with a wildcard arm
- **Token format**: frozen from 1.0. A token issued by any 1.x release verifies on any other holding the same key and settings ([Token format](./docs/API.md#token-format)); `Reason::as_str` names stay stable for logs and dashboards

### **Development Setup**
```bash
git clone https://github.com/jamesgober/csrf-sec.git
cd csrf-sec
cargo test --all-features
cargo bench
cargo clippy --all-targets --all-features -- -D warnings
```

## **Contributing**

See [`dev/DIRECTIVES.md`](dev/DIRECTIVES.md) for the engineering standards and the definition of done. Before a pull request, `cargo fmt --all`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-features` must be clean.

<hr>

<div id="license">
    <h2>License</h2>
    <p><b>csrf-sec</b> is dual-licensed under either of:</p>
    <ul>
        <li><b>Apache License, Version 2.0</b>, see <a href="./LICENSE-APACHE" title="Apache-2.0 License">LICENSE-APACHE</a> or <a href="http://www.apache.org/licenses/LICENSE-2.0" title="Apache-2.0 License" target="_blank">apache.org/licenses/LICENSE-2.0</a></li>
        <li><b>MIT License</b>, see <a href="./LICENSE-MIT" title="MIT License">LICENSE-MIT</a> or <a href="https://opensource.org/licenses/MIT" title="MIT License" target="_blank">opensource.org/licenses/MIT</a></li>
    </ul>
    <p>at your option.</p>
    <h3>Contribution</h3>
    <p>Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in <b>csrf-sec</b> by you, as defined in the Apache-2.0 license, shall be dual-licensed as above, without any additional terms or conditions.</p>
    <p>Unless required by applicable law or agreed to in writing, software distributed under the Licenses is distributed on an <b>"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND</b>, either express or implied.</p>
</div>

<div align="center">
  <h2></h2>
  <sup>COPYRIGHT <small>&copy;</small> 2026 <strong>JAMES GOBER.</strong></sup>
</div>
