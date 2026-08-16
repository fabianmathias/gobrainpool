# Changelog

Notable user-visible changes are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## v1.2.0 - 2026-08-16

### Removed

- Removed the `x509` subpackage. Providing Brainpool X.509 support means
  forking Go's `crypto/x509` wholesale — the standard library has no
  extension points for non-NIST curves — and that is a maintenance
  commitment this project isn't taking on for a general audience.
  Consumers who need it can vendor or fork the last release that
  included it (v1.1.2).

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
