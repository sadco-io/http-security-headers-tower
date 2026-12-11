# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.2] - 2026-12-11

No source or API changes. The crate's `Cargo.toml` dependency requirements are
unchanged; this release refreshes the committed `Cargo.lock`.

### Security
- **`serde_json` `1.0.154` → `1.0.157`** in `Cargo.lock`, clearing
  **RUSTSEC-2026-0649** (a `RawValue` deserialized from a `Map` skips JSON
  validation, `#25`), **RUSTSEC-2026-0650** (stack overflow when parsing a
  `Value` from untrusted input, `#24`), and **RUSTSEC-2026-0659** (undefined
  behavior in the error message for a `bool` map key that starts with a non-ASCII
  character). `serde_json` enters only transitively: through `actix-web` under
  the `actix` feature, and through `axum` in `[dev-dependencies]`. This crate
  never parses JSON. Downstream applications that parse untrusted JSON should
  update `serde_json` in their own lockfiles (`cargo update -p serde_json`).

### Dependencies
Updated locked dependency versions (`Cargo.lock` only), including Dependabot PRs
`#23` and `#26`:
- `actix-web` `4.20.0` → `4.22.0`, with `actix-http` `3.22.0` → `3.22.5`,
  `actix-router` `0.5.5` → `0.5.7` and `actix-rt` `2.15.0` → `2.16.0`.
  `actix-http` now also depends on the `hashify` proc-macro (`0.3.2`).
- `http` `1.5.0` → `1.6.0`
- `getrandom` `0.4.3` → `0.4.4` (with `r-efi` `6.0.0` → `7.2.0`)
- `pin-project-lite` `0.2.18` → `0.2.19`. 0.2.18 was yanked.
- `serde`, `serde_core` and `serde_derive` `1.0.229` → `1.0.230`. 1.0.229 was
  yanked.
- `tracing-core` `0.1.36` → `0.1.37` and `tracing-attributes` `0.1.31` → `0.1.32`
- dev-dependencies: `hyper` `1.12.0` → `1.13.1`, `hyper-util` `0.1.21` →
  `0.1.22`, `h2` `0.4.20` → `0.4.21`
- Patch releases of `bytestring`, `hashbrown`, `impl-more`, `memchr`, `mio`,
  `signal-hook-registry`, `smallvec`, `socket2`, `sync_wrapper` and
  `unicode-segmentation`

## [0.6.1] - 2026-11-29

No source or API changes. The crate's `Cargo.toml` dependency requirements are
unchanged; this release refreshes the committed `Cargo.lock`.

### Security
- **`url` `2.5.8` → `2.5.9`** in `Cargo.lock` (with `form_urlencoded` `1.2.2` →
  `1.2.3`), clearing **RUSTSEC-2026-0592** (stack overflow in `Url::origin()` on
  nested `blob:` URLs). `url` enters only under the `actix` feature, transitively
  through `actix-web`, and this crate never calls `Url::origin()`. Downstream
  `actix` applications that call it on untrusted input should update `url` in
  their own lockfiles (`cargo update -p url`).
- **`actix-http` `3.21.0` → `3.22.0`** in `Cargo.lock` (`#18`), clearing
  **RUSTSEC-2026-0552**, **RUSTSEC-2026-0553**, and **RUSTSEC-2026-0554**.
  Applications should also update `actix-http` in their own lockfiles.

### Dependencies
Updated locked dependency versions from Dependabot PR `#21` (`Cargo.lock` only):
- `actix-web` `4.19.0` → `4.20.0` (with `actix-web-codegen` `4.5.0` → `4.6.0`)
- `bytes` `1.12.1` → `1.12.2`
- `pin-project-lite` `0.2.17` → `0.2.18`

### Documentation
- Added `SECURITY.md` with the supported versions, scope, and private reporting
  process (`#18`).

## [0.6.0] - 2026-11-14

### Security
- **`actix-web` `4.15` → `4.19`** (`actix-http` `3.13.3` → `3.21.0` in `Cargo.lock`),
  clearing **RUSTSEC-2026-0446** (HTTP/1 chunked trailer request smuggling, `#15`),
  **RUSTSEC-2026-0447** (extractor size limits on compressed bodies, `#16`),
  **RUSTSEC-2026-0448** (unbounded `Decoder` decompression, `#14`), and
  **RUSTSEC-2026-0455** (large-window Brotli buffer allocation, `#13`).
  This crate already depends on `actix-web` with `default-features = false` (enabling
  none of the compression features three of those advisories require); raising the
  version floor ensures downstream `actix` users cannot resolve the unpatched
  releases through this crate.
- **`tokio` `1.53.1` → `1.54.1`** in `[dev-dependencies]` and `Cargo.lock`,
  clearing **RUSTSEC-2026-0386** (`AsyncFd::new` I/O safety, `#11`) in this
  repository's lockfile and CI. `http-security-headers` does not depend on `tokio`
  directly at runtime — under `actix`, `tokio` enters transitively through
  `actix-server` (`^1.51`), so downstream `actix` applications with existing
  lockfiles should also ensure their own resolved `tokio` is `>= 1.51.6` (on
  `1.51.x`) or `>= 1.53.3`.

### Added
- **Trusted Types CSP directives** (`#12`):
  `ContentSecurityPolicy::require_trusted_types_for`,
  `ContentSecurityPolicy::require_trusted_types_for_script`, and
  `ContentSecurityPolicy::trusted_types`. `require-trusted-types-for` validates at
  render (`to_header_value()` / `SecurityHeadersBuilder::build()`) and `parse()` time
  that at least one single-quoted sink group (such as `'script'`) is supplied and no
  nonce is attached, turning a misquoted `"script"` (which browsers silently ignore)
  into a startup error.

### Changed
- **`actix` feature MSRV raised from 1.88 to 1.89.** `actix-web` 4.18+,
  `actix-http` 3.20+, and `actix-server` 2.10 all declare `rust-version = "1.89"`.
  The MSRV for the default build and for `middleware`, `nonce`, and `observability`
  remains **1.85**.
- Dependency updates: `actix-web` `4.19`, `thiserror` `2.0.21`; dev-dependencies
  `tokio` `1.54.1`, `hyper` `1.12` (superseding `#10`).

## [0.5.0] - 2026-08-27

### Changed
- **`Error`, `CrossOriginOpenerPolicy` and `CrossOriginEmbedderPolicy` are now
  `#[non_exhaustive]`.** Adding a variant to a public enum is a breaking change, and
  these three are the ones that will grow: `Error` gains a variant whenever a header
  type is added, and both cross-origin enums track specs that have already gained
  values since this crate was written -- `credentialless` for COEP, and
  `noopener-allow-popups` for COOP, which is still missing here and can now be added
  without another break.

  `XFrameOptions`, `ReferrerPolicy` and `CrossOriginResourcePolicy` are deliberately
  left exhaustive. They are closed sets -- `X-Frame-Options` is shrinking rather than
  growing, with `ALLOW-FROM` obsolete and `frame-ancestors` superseding it -- so the
  cost of a wildcard arm buys nothing there.

  Applying `#[non_exhaustive]` is itself breaking, while removing it is not, so it is
  cheaper to decide now than after 1.0.

### Migration from 0.4
- If you `match` on `Error`, `CrossOriginOpenerPolicy` or `CrossOriginEmbedderPolicy`,
  add a wildcard arm. Constructing them and passing them to the builder is unaffected,
  which is how these types are used in practice.
- No other API changed.


## [0.4.0] - 2026-08-27

### Added
- **`Content-Security-Policy-Report-Only`**, via
  `SecurityHeadersBuilder::content_security_policy_report_only`. The browser evaluates
  the policy and reports violations without enforcing it, which makes it the safe way
  to trial a tighter policy against real traffic: keep the permissive policy enforcing,
  put the intended one in report-only, and read the reports before swapping them.
  Both headers can be set at once and both are sent.
- `SecurityHeaders::content_security_policy_report_only()`,
  `csp_report_only_with_nonce()` and `nonce_header_pairs()`.
- **`if_not_present()`** on `SecurityHeadersLayer` and `SecurityHeadersMiddleware`.
  The middleware then fills in only the headers a response does not already carry,
  instead of overwriting them. For routes that legitimately set their own value -- a
  page building a bespoke CSP, an endpoint that must be framable. Overwriting remains
  the default, so existing behaviour is unchanged.

### Notes
- Released as 0.4.0 rather than 0.3.1. Everything here is additive and nothing was
  removed or changed, so `^0.3` users are not broken -- but for a `0.y.z` crate the
  `y` position is the one that signals new API, and these are new public items.
- When either policy asks for a nonce, both are rendered with the **same** per-request
  nonce, and it is the same value handed to the handler. A report-only dry run is only
  meaningful if it carries the nonce of the policy it is rehearsing.
- A policy that does not use a nonce stays in the pre-rendered set from 0.3.0, so
  adding a report-only policy costs nothing per request unless it needs a nonce.


## [0.3.0] - 2026-08-26

### Added
- **Permissions-Policy support.** New `PermissionsPolicy` type with `deny`, `self_only`,
  `any` and `allow` builders, plus `parse`. The `Error::InvalidPermissionsPolicy` variant
  has existed since 0.1.0 with nothing behind it; this is what it was waiting for.
  `Strict` and `Balanced` presets now emit the header.
- **Per-request CSP nonces**, behind the new `nonce` feature. `ContentSecurityPolicy::with_nonce()`
  and `nonce_for([...])` mark directives to receive one; the Tower and Actix middleware
  mint a fresh nonce per request, place it in the request extensions (`Extension<Nonce>`
  in Axum, `web::ReqData<Nonce>` in Actix) and write the matching value into the header.
- `Preset::BalancedNonce` — `Balanced` with a per-request nonce instead of `'unsafe-inline'`,
  identical in every other respect.
- `ContentSecurityPolicy`: `strict_dynamic()`, `report_uri()`, `report_to()`, `get()`,
  `len()`, `is_empty()` and `requires_nonce()`.
- `SecurityHeaders::header_pairs()` — the pre-rendered `(name, value)` pairs, available
  with no feature flags, for frameworks this crate has no integration with.
- `SecurityHeaders::needs_nonce()` and `csp_with_nonce()`.
- `SecurityHeadersLayer::config()` and `SecurityHeadersMiddleware::config()`.
- CI (test on stable + beta, feature powerset via `cargo hack`, both MSRV floors, fmt,
  clippy, `cargo package`, `cargo deny`, `cargo machete`), a weekly advisory cron,
  `dependabot.yml`, `deny.toml` and `.gitattributes`. The crate had no CI at all.
- `examples/axum_nonce.rs`, demonstrating a nonced script running and an un-nonced one
  being blocked.
- `tests/nonce_middleware.rs` — end-to-end checks that the nonce a handler receives is
  the nonce the browser is told to trust, and that nonces never repeat.

### Fixed
- **Security headers could silently vanish.** The middleware wrapped every header insert
  in `if let Ok(...)`, so a policy that rendered to something `HeaderValue` rejects — a
  stray control character or non-ASCII byte in a CSP source, say — produced a response
  with that header simply absent, with no error and no log. CSP sources, CSP directive
  names and Permissions-Policy origins are now validated when the policy is rendered, and
  `SecurityHeadersBuilder::build()` renders every header, so an unrepresentable value is
  a `build()` error instead.
- **Header values were re-rendered on every response.** The CSP was re-sorted,
  re-formatted, re-allocated and re-parsed into a `HeaderValue` for each request. Values
  are now rendered once at `build()` time and stored as a ready-made `HeaderMap`; applying
  them is a few refcount bumps.
- `rust-version` was `1.75.0`, which the crate could not build with. It is now `1.85`,
  with the `actix` feature documented and CI-enforced at `1.88`.
- `cargo fmt --check` did not pass on three example files.
- **docs.rs rendered an incomplete page.** The manifest never told docs.rs to enable
  features, and the default set is empty, so every optional module was omitted --
  `http_security_headers/middleware/index.html` is a 404 on docs.rs for 0.2.0, on a
  crate whose headline feature is Tower middleware. `[package.metadata.docs.rs]
  all-features = true` fixes it from 0.3.0 onward; the metadata is baked in at publish
  time and cannot be backfilled for 0.1.0 or 0.2.0.

### Changed
- **MSRV raised to 1.85** (1.88 with the `actix` feature). See above — the previous
  declaration was not buildable.
- **Removed three features that did nothing.** `validation`, `metrics` and `axum` declared
  `regex`, `metrics` and `axum-core` respectively, and no code referenced any of them.
  Enabling them only added weight to downstream dependency trees. The Tower layer already
  works with Axum; no `axum` feature is needed for it.
- `actix-web` is now depended on with `default-features = false, features = ["macros"]`.
  A header middleware needs none of HTTP/2, compression or cookie handling, and dropping
  them also drops `h2` 0.3 — whose newest release still carries GHSA-q83h-524g-xf6h, with
  the fix only in the 0.4 line that actix-http 3.x cannot use. An application that enables
  actix-web's `http2` itself still resolves `h2` 0.3; this crate is simply no longer the
  reason.
- `SecurityHeadersLayer::new` and `SecurityHeadersMiddleware::new` now accept
  `impl Into<Arc<SecurityHeaders>>`, so an owned `SecurityHeaders` works as well as an
  `Arc`. Existing `Arc` call sites are unaffected.
- `Preset` is now `#[non_exhaustive]`, so future presets are not a breaking change.
- `ContentSecurityPolicy` and `PermissionsPolicy` store directives in a `BTreeMap`, so
  ordering is deterministic by construction rather than by a sort at render time.
- `SecurityHeaders` fields are private; the existing accessors are unchanged.
- `Preset::Balanced` documents plainly that its `'unsafe-inline'` means it is not an XSS
  control, and points at `BalancedNonce`. Its behaviour is unchanged apart from the new
  Permissions-Policy header.
- Packaging allow-list added (`include`); the published crate is 28 files / 46.5 KiB
  compressed.
- Dependency floors raised: tower 0.5.3, http 1.5.0, http-body 1.1.0, pin-project-lite
  0.2.17, actix-web 4.15, futures-util 0.3.34, tracing 0.1.44, thiserror 2.0.20.
  Dev-dependencies: axum 0.8.9, http-body-util 0.1.5, bytes 1.12.1, hyper 1.11.
- Lockfile refreshed; `time` 0.3.44 → 0.3.55 clears RUSTSEC-2026-0009.
- Repository moved to the `sadco-io` organisation and the URL corrected to
  `sadco-io/http-security-headers-tower` in `Cargo.toml`, the README badge and the
  changelog links. Through 0.2.0 these pointed at `danielrcurtis/http-security-headers`,
  a repository that does not exist. GitHub redirects the old URLs. The crate remains
  published as `http-security-headers`.

### Migration from 0.2

- Drop `features = ["validation"]`, `["metrics"]` or `["axum"]` — they did nothing. For
  Axum, use `features = ["middleware"]`.
- If you match on `Preset`, add a wildcard arm; it is now `#[non_exhaustive]`.
- If you build a CSP or Permissions-Policy from values that are not plain visible ASCII,
  `build()` now returns an error where 0.2 silently dropped the header at request time.
- Rust 1.85 or newer is required (1.88 with `actix`).

## [0.2.0] - 2026-03-30

### Changed
- Bump dependency versions: tower 0.5.2, http-body 1.0.1, pin-project-lite 0.2.16, actix-web 4.11, futures-util 0.3.31, tracing 0.1.41, metrics 0.24.2, regex 1.12.2
- Bump dev-dependency versions: tower 0.5.2, http 1.3.1, http-body-util 0.1.3, bytes 1.10.1, hyper 1.7

### Fixed
- CSP `to_header_value()` now produces deterministic directive ordering (sorted alphabetically)
- HSTS validation now runs at `build()` time — invalid preload configurations are caught immediately instead of being silently dropped at request time
- Populate LICENSE-MIT with full license text

## [0.1.0] - 2025-11-08

### Added
- Initial release
- Type-safe security header configuration
- Builder pattern for ergonomic API
- Preset configurations (Strict, Balanced, Relaxed)
- Support for 8 security headers:
  - Content-Security-Policy (CSP)
  - Strict-Transport-Security (HSTS)
  - X-Frame-Options
  - X-Content-Type-Options
  - Referrer-Policy
  - Cross-Origin-Opener-Policy (COOP)
  - Cross-Origin-Embedder-Policy (COEP)
  - Cross-Origin-Resource-Policy (CORP)
- Tower middleware support
- Comprehensive test suite (36 tests, 100% coverage)
- Documentation and examples
- Feature flags for optional dependencies

[Unreleased]: https://github.com/sadco-io/http-security-headers-tower/compare/v0.6.2...HEAD
[0.6.2]: https://github.com/sadco-io/http-security-headers-tower/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/sadco-io/http-security-headers-tower/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/sadco-io/http-security-headers-tower/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/sadco-io/http-security-headers-tower/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/sadco-io/http-security-headers-tower/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/sadco-io/http-security-headers-tower/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/sadco-io/http-security-headers-tower/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/sadco-io/http-security-headers-tower/releases/tag/v0.1.0
