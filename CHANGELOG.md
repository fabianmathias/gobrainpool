# Changelog

Notable user-visible changes are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## Unreleased

### Changed

- The package documentation and README no longer describe the module in the
  vocabulary of a validated cryptographic implementation. They now state that it
  is neither audited nor externally reviewed, and spell out the constant-time
  scope, the low-S malleability, the raw ECDH output and the absence of
  zeroization.
- Comments in `indicator.go`, `cast.go`, `hmacdrbg.go` and `rand.go` no longer
  cite FIPS 140-3 IGs or AIS 20/31 as requirements. Citations that identify an
  algorithm (RFC 6979, FIPS 186-5 bits2int, SP 800-90A §10.1.2.5) remain.
- The signing error messages no longer call a rejected call a "non-approved
  operation". They now name the rule: `digest length must equal curve byte size
  (SetEnforceApproved is on)`. Code matching the old text needs updating. The
  `SetEnforceApproved` and `EnforceApproved` identifiers are unchanged.

### Fixed

- `VerifyASN1`, `SignASN1` and `PrivateKey.Sign` returned a nil pointer
  dereference on a zero-value key instead of `false` or an error.
- The reseed counter of the internal HMAC-DRBG now starts at 1 and is compared
  with a strict `>`, as SP 800-90A §10.1.2.3 and §10.1.2.5 specify. It counts
  every nonce candidate, a rejected one included, because RFC 6979 §3.3 b makes
  each candidate its own Generate request. No change to the emitted bytes.
- The `[1, N-1]` nonce retry loop is bounded at 128 attempts instead of being
  unbounded, matching the bound the rest of the package already uses.

## v1.2.0 - 2026-08-16

### Removed

- Removed the `x509` subpackage. Providing Brainpool X.509 support means
  forking Go's `crypto/x509` wholesale — the standard library has no
  extension points for non-NIST curves — and that is a maintenance
  commitment this project isn't taking on for a general audience.
  Consumers who need it can vendor or fork the last release that
  included it (v1.1.2).
- Note on versioning: removing an exported package is a breaking change
  and would call for a major bump under strict SemVer. It is released
  here as a minor because the package had no known external consumers,
  and the `/v2` import path that a major bump requires would have added
  permanent friction for every future user. The module therefore stays
  on the v1 path.

## v1.1.2 - 2026-07-16

### Changed

- Synchronized the shared X.509 name-constraint and certificate-verification
  logic with Go 1.26.5 while preserving the isolated Brainpool hooks.
- Documented the X.509 fork's exact upstream baseline and intentional local
  delta in `x509/UPSTREAM.md`.
- Clarified that the X.509 fork does not load operating-system trust stores;
  callers must provide roots explicitly or register fallback roots.
- Updated the direct `golang.org/x/crypto` dependency to v0.54.0.
- Updated CI to test the module's actual minimum Go version, Go 1.26.

### Fixed

- Fixed exact email name constraints with the same local part on different
  domains overwriting each other, which could cause an excluded mailbox to be
  accepted.
- Fixed empty DNS-name handling in excluded name constraints.
- Carried forward upstream fixes for hostname matching, certificate-chain
  signature-check limits, and certificate-policy pruning.

## v1.1.1 - 2026-06-10

- Restored the verbatim Apache-2.0 license text and corrected documentation.

## v1.1.0 - 2026-05-06

- Added the `x509` subpackage, based on Go's `crypto/x509`, with Brainpool
  parsing, marshaling, signing and verification support.

## v1.0.0 - 2026-04-22

- First stable release of the constant-time Brainpool ECDSA and ECDH API for
  BP256r1, BP384r1 and BP512r1.
