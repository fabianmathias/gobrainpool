# gobrainpool

Pure-Go Brainpool elliptic curves (BP256r1, BP384r1, BP512r1) per
[RFC 5639](https://datatracker.ietf.org/doc/html/rfc5639), with
constant-time ECDSA and ECDH.

A focused alternative to `ProtonMail/go-crypto/brainpool` (deprecated
`*big.Int`, not constant-time) and `ebfe/brainpool` (non-constant-time
per its own file header). The API mirrors `crypto/ecdh`: opaque curve
handles, byte-only keys.

## Install

```
go get github.com/fabianmathias/gobrainpool
```

Pure Go, no cgo. The minimum supported Go version is 1.26.

## Usage

```go
priv, _ := gobrainpool.BP256r1().GenerateKey(rand.Reader)

hash := sha256.Sum256(msg)
sig, _ := gobrainpool.SignASN1(rand.Reader, priv, hash[:])
ok := gobrainpool.VerifyASN1(priv.PublicKey(), hash[:], sig)

shared, _ := priv.ECDH(peer)
```

Full API on
[pkg.go.dev](https://pkg.go.dev/github.com/fabianmathias/gobrainpool).
For X.509 handling, see the [`x509`](x509/) subpackage. It is a focused
fork of Go's `crypto/x509` with Brainpool key, certificate, CSR and
signature support. The fork does not read operating-system trust stores;
callers provide trusted roots explicitly. Its upstream version and local
delta are recorded in [`x509/UPSTREAM.md`](x509/UPSTREAM.md).

## Status

Personal open-source project, maintained in spare time. Not
independently audited.

What's tested here:

- RFC 7027 definitional vectors
- Project Wycheproof ECDSA suites for BP256r1 / BP384r1 / BP512r1
- Scalar multiplication cross-checked against an independent
  `math/big` reference implementation
- Approved-parameter enforcement
  (`indicator_test.go`)
- Brainpool X.509 certificate and PKCS#8 round trips on all three curves
- X.509 regressions carried forward from the tracked Go standard library

Under the hood: Renes-Costello-Batina complete projective formulas,
fiat-crypto generated field arithmetic, RFC 6979 deterministic ECDSA,
strict DER via `golang.org/x/crypto/cryptobyte`. See
[`doc.go`](doc.go) for the longer story.

## Security

Threat model and private disclosure: [SECURITY.md](SECURITY.md).

## License

Apache-2.0 ([LICENSE](LICENSE)). The [`x509`](x509/) subpackage
carries Go's BSD-3-Clause. Third-party material in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
