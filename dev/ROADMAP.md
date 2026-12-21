# csrf-sec - Roadmap

> Path from scaffold to a stable 1.0. Hard parts are front-loaded; each phase has hard exit criteria.
> Design and decisions: [`PLAN.md`](./PLAN.md).
>
> **Anti-deferral rule:** no listed hard task moves to a later phase unless this file records the move and the reason.

## v0.1.0 - Scaffold (DONE, 2026-10-21)
- [x] Manifest, README, CHANGELOG, REPS, dual license, CI, deny, clippy, rustfmt, DIRECTIVES, ROADMAP, PLAN.

## v0.2.0 - Design lock (DONE, 2026-10-21)
Exit: the full public API (types, signatures, errors, reasons, examples) written in `docs/API.md`; every open decision in `PLAN.md` answered and logged; the token format frozen on paper.
- [x] Open decisions O-1 to O-7 answered and logged (D-008 to D-014).
- [x] Token format, MAC input encoding, and masking written byte by byte.
- [x] Tier 1, Tier 2, and Tier 3 signatures; `Binding`; `RequestFacts`; `Verdict`, `Reason`, `Rejected`; errors (D-015 to D-026).
- [x] Feature flags (`std`, `alloc`) and what each adds.

## v0.3.0 - Core (DONE, 2026-10-21)
Exit: tokens issue and verify end to end under a key ring with rotation; `check` applies layer 1 and layer 2 per mode; every verify-path reason and every branch of the policy diagram has a test.

The policy layer, modes, and builder moved here from `0.4.0` (PLAN D-027).
- [x] Constant-time base64url codec, canonical only.
- [x] Key ids, key ring (signing, accepted, retired), subkey derivation, wiping, rotation and promotion.
- [x] Raw token, MAC input encoding, masking, issue and verify; lifetime and skew; `StaleSession`; scopes and `WrongScope`.
- [x] `RequestFacts`, method classification, Fetch Metadata, `Origin`, `Referer` origin, allowlist, sibling subdomains, `Origin: null`.
- [x] `Strict`, `TokenOnly`, `PolicyOnly`.
- [x] Tier 1, Tier 2 (`Binding`, builder), Tier 3 (`_at` calls, `PadSource`, `OsPads`).
- [x] Zero-allocation test on issue, verify, check, and every rejection path.
- [x] Independent reimplementation test of the token format.
- [x] Examples (`basic`, `rotation`); `docs/API.md` compiled as a doctest.

## v0.4.0 - One-time tokens (DONE, 2026-10-21)
Exit: a one-time token passes exactly once; forged one-time tokens never reach the store; a failing store fails closed.
- [x] Format version 2 (nonce), its own subkey label; independent reimplementation test.
- [x] `NonceStore` (`consume`, records used nonces only; issue never touches it), `NonceUse`, `StoreError`, `Binding::once`, `AlreadyUsed`, `StoreUnavailable`.
- [x] `MemoryStore`: sharded, bounded, expiring, restart-safe; concurrency tests (exactly one of eight concurrent verifies passes).
- [x] A spy store proves forged, wrong-session, wrong-scope, expired, and malformed tokens never reach `consume`, and issuing never calls it.
- [x] Zero allocation on the one-time path with an allocation-free store.

## v0.5.0 - Feature complete (DONE, 2026-10-21)
Exit: every planned feature present and tested; the `no_std` core builds for a bare-metal target in CI.
- [x] Bare-metal `no_std` build check in CI (`thumbv7em-none-eabi`, stable and 1.85).
- [x] Ideas from `PLAN.md` section 15 resolved: key fingerprints and ring introspection adopted; detection guidance adopted as docs; session epoch, audience, custom-header, simple-content-type, and store-free replay filter rejected with reasons (D-041 to D-047).
- [x] Recipes: no server session, revoking a session's tokens, tenants, single-page applications, logging.
- [x] README in full form; examples for each tier (`basic`, `rotation`, `tier3`).
- [x] `Send + Sync` asserted for every public type.

## v0.6.0 - Optimization (DONE, 2026-10-21)
Exit: measured numbers replace every estimate in the docs; at least 20% faster than the best competitor at equal or stronger security.
- [x] `criterion` benchmarks for issue, verify, check, the policy, rejections, session lengths, one-time tokens, pads, and setup (`benches/csrf.rs`).
- [x] Competitor comparison harness (`dev/bench-compare`, outside the published crate): 3.2x faster issue, 3.1x faster verify than `csrf` 0.5 HMAC, the fastest variant.
- [x] Allocation-counting test on the verify path (done in `0.3.0`).
- [x] Tuning pass with each change measured: tag compare, SWAR codec, origin parsing, cross-site path (D-050 to D-055).
- [x] `docs/PERFORMANCE.md`; every estimate in README, API, and PLAN replaced by a measurement.

## v0.7.0 - Hardening (DONE, 2026-10-21)
Exit: an attack test for every threat T1-T15 that fails to get through; fuzz targets run clean; the constant-time smoke test runs in CI.
- [x] Attack tests T1-T15 (`tests/attacks.rs`).
- [x] Property tests: round trip, character changes, wrong session, scope, key, arbitrary input, policy, validity window (`tests/properties.rs`).
- [x] Fuzz targets with invariants: `verify`, `mutate`, `policy`, `once`; CI smoke run of 30 seconds each.
- [x] Statistical timing test (dudect method) for the tag comparison and the codec, with a control; CI smoke run; 2,000,000-sample run at \|t\| < 4.5 passed locally.

## v0.8.0 - Alpha (DONE, 2026-10-21)
Exit: the API holds up in a complete adapter and against real browsers; every mutant of the crate is caught.
- [x] API review against a complete adapter (`examples/server.rs`): no public change needed (PLAN D-061).
- [x] Real-browser check: same-origin passes, cross-site and same-site posts are refused, with the browser's own headers.
- [x] Docs complete: the adapter guide in `docs/API.md` (values, checklist, caching, URLs); examples for each tier (`basic`, `rotation`, `tier3`, `server`).
- [x] Mutation testing: every mutant caught; two real test gaps found and closed; CI on changed code, weekly full run (D-059, D-062).

## v0.9.0 - Release candidate (DONE, 2026-10-21)
Exit: an independent adversarial review with every finding fixed test-first; the long constant-time run passes; the API is the 1.0 candidate.
- [x] Adversarial review: no forgery found; medium (one session filling the one-time store) and low findings fixed test-first (`tests/review.rs`, PLAN D-065 to D-074).
- [x] Second adversarial review of those fixes: no forgery; two one-time replay paths, a store sizing gap, and key-copy hygiene fixed test-first (PLAN D-075 to D-081).
- [x] One-time lifetime, per-session store quota, fail-closed time ranges, rotation boundary, malformed own origin and `Referer`.
- [x] Documentation corrected where the review found it overstated.
- [x] Long constant-time run (2,000,000 samples per class, \|t\| < 4.5).

## v0.9.1 - Audit and OWASP alignment (DONE, 2026-10-21)
- [x] The DIRECTIVES 3.10 audit: every planned feature present or its outcome recorded (PLAN D-082 to D-086); a property test for every section-4 invariant; the no-allocation test reaches every refusal reason; every doc claim checked against the build; README and `docs/API.md` compiled as doctests; `cargo doc` in all feature modes in CI.
- [x] Checked point by point against OWASP's CSRF Prevention Cheat Sheet; two deliberate differences recorded (D-088, D-089); the guidance it gives the application is in the docs.
- [x] Optional expiry: `Builder::no_expiry` (D-088).
- [x] Long constant-time run on this code (2,000,000 samples per class, |t| < 4.5).

## v0.9.2 - Third review (DONE, 2026-11-07)
- [x] Third adversarial review, every finding fixed test-first (`tests/review.rs`, `r3_*`; PLAN D-092 to D-097).
- [x] Token test vectors with an independent implementation in CI, `cargo semver-checks` in CI, `SECURITY.md`.
- [x] Minimum `crypt-io` 1.2.2 (D-098).

## v0.9.3 - Polish (DONE, 2026-11-08)
- [x] Cluster tests: nodes sharing one one-time store with only set-if-absent and expiry; exactly once under concurrency, two-step rotation under traffic, clocks apart by the skew, a store outage, a mis-deployed key (`tests/cluster.rs`, D-099). Each test shown to fail against a broken store.
- [x] Every doc claim checked against the code again; nine places that had fallen behind 0.9.2 corrected.
- [x] Hot paths since v0.9.0 checked for added work: a few instructions per call (D-100). Fresh absolute numbers wait for the full gate.
- [x] The weekly full mutation run covers this source: 788 mutants, none missed.
- [x] Long fuzzing on this source: three hours per target, no finding (`verify` 157M executions, `mutate` 107M, `policy` 155M, `once` 17M).

## v0.9.4 - First integration (DONE, 2026-11-11)
- [x] web-net 0.9 (its CSRF step) and gatekeeper-io 0.4 (sign-in) read against csrf-sec 0.9.3 from crates.io (D-101). Two gaps in csrf-sec's guide, both documentation: a scoped token checked without its scope fails as `bad_mac`, and two layers on one request must share a binding; `policy` then `verify` is a supported split, now held equal to `check` in `Strict` by a property test.
- [x] Integration defects on the other side reported upstream: the login token's scope against web-net's guest binding, web-net's reason codes missing three reasons, gatekeeper-io's refusal signal dropping the reason and severity, and no test that runs the two together.

## v0.10.0 - Simplicity (DONE, 2026-11-11)
Every public item checked for one-line common uses, plain names, and one way to do each thing (D-102 to D-106). Breaking, with a migration note.
- [x] `RequestFacts::from_headers`: checking a request is one line, and it reads `Referer` (D-102).
- [x] `Csrf::generate_key` (D-103).
- [x] `PadSource` and `OsPads` renamed `RandomSource` and `OsRandom` (D-104).
- [x] `RequestFacts::with_class`, public `FetchSite`, and `Token::len`/`is_empty` removed (D-105).
- [x] `docs/API.md` lists every public item: a script checked all 34 exported items and all 60 public functions (D-106).

## v0.11.0 - Fourth review (DONE, 2026-11-11)
An independent review of 0.10.0: no forgery, no pass forged; two low findings and four notes (D-107 to D-112).
- [x] F-1: the own origin is configuration, required in `Strict` and `PolicyOnly`; nothing left to the token as `NoFacts` (D-107).
- [x] F-2: `Reason::Forgotten` for a token the one-time store cannot vouch for, not `already_used` (D-108).
- [x] F-3: `Origin` and `Referer` trimmed (D-109). F-5: one-time links documented (D-110). F-6: `PolicyOnly` and `Sec-Fetch-Site: none` recorded (D-111). F-4: a fast fixed-size constant-time compare asked of crypt-io (D-112).
- [x] The runtime dependency tree reviewed: seven third-party crates, all crypt-io's audited crypto, kept as the recorded exception (D-113, decided 2026-11-19).

## v0.11.1 - Wipes and compare through crypt-io (DONE, 2026-11-29)
- [x] The tag comparison uses crypt-io's `Tag::ct_eq` and the MAC buffers `crypt_io::wipe`; crypt-io floor 1.7 (D-114).
- [x] README in the portfolio format; `docs/README.md` index; `SECURITY.md` names the supported line.

## v1.0.0-rc.1 - Release candidate (DONE, 2026-12-09)
The API and token format 1.0 will freeze, published for use before the freeze. No change to the code since 0.11.1, only to its documentation (D-115, D-116).
- [x] Names signed off and the integration done (below).
- [x] The shared one-time store moved to 1.x: it adds an adapter and changes nothing published (D-115).
- [x] A fifth review, of the changes since 0.10.0: no forgery, no pass, no replay; documentation fixes only (D-116).
- [x] The full gate on this release: CI on every platform and toolchain; mutation testing over the whole crate, 787 mutants, 714 caught, 73 unviable, none missed; the constant-time tests at 2,000,000 samples per class, |t| 1.20 (decoding) and 1.39 (tag comparison) against 4.5; benchmarks measured again and `PERFORMANCE.md` updated; the docs' claims checked against them. Fuzzing: two hours per target on the 0.11.1 code, which this release does not change.

## v1.0.0 - Stable (DONE, 2026-12-21)
1.0 freezes the API until 2.0 and the token format for 1.x, and a crates.io version cannot be taken back, so it waits until the API has been used for real. Each item below is required; nothing is ticked on intent.

**Proven in use**
- [x] **A real integration.** gate-net (sessions) and the web-net adapter use csrf-sec from crates.io, in front of real routes: login, logout, a form, a `fetch` API. Every piece of friction they hit is fixed in a 0.9.x or 0.10 release first. *Done (0.11.1):* gatekeeper-io 0.8.0 (which took over from gate-net) and web-net 0.14.0 both depend on csrf-sec 0.11.1 from crates.io. gatekeeper-io's `tests/web_app.rs` signs in through web-net's `App` (login form, `POST /login`, a signed-in form post, logout) and stops a forged login token; web-net's `tests/actions.rs` covers the `fetch` path, the `x-csrf-token` header with the origin policy. The friction found along the way was fixed in 0.9.4 to 0.11.1.
- [x] **The API names, signed off by James.** Every public name is one to live with until 2.0: `Csrf`, `Binding`, `once`, `previous_session`, `check_with`, `no_expiry`, `RequestFacts`, `Reason` names. *Done (2026-12-09):* every public name in 0.11.1 approved as it stands, including the `Reason` log codes, the two wire names (`csrf_token`, `x-csrf-token`) and the feature names; no renames.

**Locked down**
- [x] **Token test vectors.** Eight tokens and a fingerprint from fixed inputs (`tests/vectors.rs`, `docs/TEST_VECTORS.md`), rebuilt in CI by an independent Python implementation with its own BLAKE3 (`dev/reference/vectors.py`, D-091).
- [x] **`cargo semver-checks` in CI**, against the last release on crates.io.
- [x] **`SECURITY.md`.** Private reporting by email, supported versions, response times. (GitHub's private vulnerability reporting is off for the repository; turning it on is a repository setting for James.)

**Checked again on the final commit**
- [x] **A third adversarial review**, of everything since the second: no forgery; one replay after a configuration change (`no_expiry` moved the default one-time lifetime), one-time `GET` not checked, rotation grace for long one-time tokens, a clock bound, and doc gaps, all fixed test-first in 0.9.2 (`tests/review.rs`, `r3_*`; PLAN D-092 to D-097). Any code change after this needs its own review before 1.0. *Since:* a fifth review covered 0.11.0 and 0.11.1 (D-116).
- [x] **Long fuzzing**: hours per target, not the CI smoke run, with no finding. *Last run:* 0.11.1 source, two hours per target, no finding (`verify` 521M executions, `mutate` 344M, `policy` 451M, `once` 69M); repeat on the final commit if the source changes. 1.0.0-rc.1 changed only comments and docs in `src/`, and 1.0.0 changes nothing in `src/`.
- [x] **The full gate on the release commit**: all platforms and toolchains, mutation testing over the whole crate, the long constant-time run, benchmarks re-measured and `PERFORMANCE.md` updated, every doc claim still true. *Last run:* 1.0.0-rc.1, all passed (above); 1.0.0 changes only the version and its docs, so those results hold; the local gate and CI ran again on the 1.0.0 commit.
- [x] **Time in use on a release candidate**, with nothing found that changes the API or the token format, and the go for 1.0. *Done (2026-12-21):* 1.0.0-rc.1 in production use behind web-net 0.16 and gatekeeper-io 0.10 since 2026-12-11 with nothing reported; weekly mutation testing green; James gave the go (D-117).

**Later, additive in 1.x** (not required for 1.0)
- A shared one-time store: a `NonceStore` over a store the gates of several nodes share, set-if-absent with expiry, tested with several nodes consuming the same tokens at once, and the cluster rules (same keys, same `once_lifetime`) checked at deployment. `tests/cluster.rs` already proves the set-if-absent contract is enough, with several nodes racing; the adapter and the deployment check wait on a real deployment (moved out of 1.0, D-115).
- Adapter conformance kit: captured browser header sets for adapters to test against (D-085).
- Example adapters for common frameworks.
