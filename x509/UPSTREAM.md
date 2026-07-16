# Upstream provenance

This package is based on `crypto/x509` from Go 1.26.5.

The intended local delta is deliberately small:

- Brainpool public/private-key parsing and marshaling hooks
- Brainpool ECDSA signature creation and verification hooks
- local `godebugSetting` stubs for inaccessible standard-library internals
- no operating-system trust-store integration (`root_stub.go`)

Verification, name-constraint, policy, certificate-pool, and ASN.1 parsing
logic otherwise follows the upstream implementation. When updating the fork,
diff every shared source file against `$GOROOT/src/crypto/x509` and carry the
applicable upstream regression tests forward before applying the local hooks.

