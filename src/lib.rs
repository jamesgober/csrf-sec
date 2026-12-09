//! # csrf_sec
//!
//! Request-forgery protection for Rust services: signed, session-bound tokens
//! masked per response, plus Fetch Metadata and Origin policy. Stateless,
//! protocol-free, no allocation on verify (outside the store a one-time
//! token uses).
//!
//! csrf-sec answers one question for every state-changing request: **did this
//! request come from our own page, for this session?** It answers with
//! independent checks, so one failing defence does not open the door:
//!
//! 1. **Request origin policy.** Browsers send `Sec-Fetch-Site` and `Origin`
//!    on unsafe requests, and an attacker's page cannot set either. A
//!    cross-site unsafe request is refused before any token work.
//! 2. **A signed, session-bound token.** Keyed BLAKE3 over the session id
//!    (and optionally a scope), masked with fresh randomness on every
//!    response so a compression side channel (BREACH) cannot recover it.
//! 3. **Cookie guidance** for the session cookie (`__Host-`, `SameSite`),
//!    applied by your cookie layer.
//!
//! It never parses HTTP: your adapter hands it the session id, the submitted
//! token, and the request's origin facts as plain values. Any node holding the
//! key ring verifies any token; there is nothing to store or replicate.
//!
//! ## Tier 1
//!
//! ```
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use csrf_sec::{Csrf, RequestFacts};
//! # let headers = std::collections::HashMap::from([("sec-fetch-site", "same-origin")]);
//!
//! # let key = Csrf::generate_key()?;
//! let csrf = Csrf::new(key, "https://example.com")?; // a stored 32-byte key, from Csrf::generate_key() once
//!
//! // Rendering a form: 59 characters, different on every call.
//! let token = csrf.issue("session-id")?;
//!
//! // Handling the POST: request policy and token.
//! let facts = RequestFacts::from_headers("POST", |name| headers.get(name));
//! csrf.check(&facts, "session-id", &token)?;
//!
//! // Token only, for clients that send no browser headers:
//! csrf.verify("session-id", &token)?;
//! # Ok(())
//! # }
//! ```
//!
//! A refusal is a [`Rejected`] with a [`Reason`] and a severity hint for logs
//! and scoring; send the client a generic 403.
//!
//! ## Tier 2
//!
//! A [`Binding`] adds a scope (one action), the previous session id, or a
//! [`NonceStore`] for one-time tokens, and [`Csrf::builder`] configures keys,
//! rotation, lifetime, skew, [`Mode`], and allowed origins.
//!
//! ## Tier 3
//!
//! The `_at` calls take the time and the randomness source explicitly and
//! work without `std` (with `alloc`).
//!
//! ## Cost
//!
//! Issue is one keyed BLAKE3 compression (while the session id and scope
//! together fit in 56 bytes; longer inputs add a block per 64 bytes), a
//! 22-byte pad, and a fixed-length constant-time base64url pass; verify is the
//! same MAC and pass plus a 16-byte constant-time compare: 116 ns and 115 ns
//! (measured, Linux, Ryzen 9 9950X3D; the Tier 1 calls add a clock read), no
//! allocation, no lock. The request policy is byte comparisons on
//! values the adapter already has: 1.2 ns on Fetch Metadata. Every number is
//! in `docs/PERFORMANCE.md`.
//!
//! ## What it does not stop
//!
//! Cross-site scripting defeats every CSRF defence, because script on the page
//! can read the token: that is stopped by output encoding and a content
//! security policy. Clickjacking is stopped by `frame-ancestors`.
//!
//! ## Cookie guidance
//!
//! Give the session cookie the `__Host-` prefix, `SameSite=Lax` (or
//! `Strict`), `Secure`, and `HttpOnly`. The prefix is what stops a sibling
//! subdomain from planting a cookie: an attacker who could plant a session id
//! of their own could also fetch a valid token for it, and the MAC alone
//! cannot tell. In `Strict` mode the request policy refuses that cross-site
//! post as well.

#![doc(html_root_url = "https://docs.rs/csrf-sec")]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(not(any(feature = "std", test)), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

mod b64;
mod binding;
mod csrf;
mod error;
mod key;
mod once;
mod pad;
mod policy;
mod token;
mod verdict;

pub use crate::{
    binding::Binding,
    csrf::{Builder, Csrf, DEFAULT_LIFETIME, DEFAULT_ONCE_LIFETIME, DEFAULT_SKEW},
    error::Error,
    key::{KEY_LEN, KeyFingerprint, KeyId, KeyInfo, KeyRole, MAX_KEYS},
    once::{NONCE_LEN, NonceStore, NonceUse, ONCE_TOKEN_LEN, StoreError},
    pad::RandomSource,
    policy::{MethodClass, Mode, RequestFacts},
    token::{TOKEN_LEN, Token},
    verdict::{OriginCheck, Reason, Rejected, Verdict, Verified},
};

#[cfg(feature = "std")]
pub use crate::{once::MemoryStore, pad::OsRandom};

/// Crate version string, populated by Cargo at build time.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Suggested name of the hidden form field that carries the token.
pub const FIELD_NAME: &str = "csrf_token";

/// Suggested name of the request header that carries the token (for
/// `fetch` and XHR callers).
pub const HEADER_NAME: &str = "x-csrf-token";

/// Compiles and runs the Quick Start in `README.md`.
#[cfg(all(doctest, feature = "std"))]
#[doc = include_str!("../README.md")]
struct Readme;

/// Compiles and runs every `rust` example in `docs/API.md`, so the reference
/// cannot drift from the build.
#[cfg(all(doctest, feature = "std"))]
#[doc = include_str!("../docs/API.md")]
struct ApiReference;

#[cfg(test)]
mod tests {
    use super::VERSION;

    #[test]
    fn version_matches_manifest() {
        assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
        let release = VERSION.split('-').next().unwrap_or(VERSION);
        assert_eq!(release.split('.').count(), 3, "expected MAJOR.MINOR.PATCH");
    }
}
