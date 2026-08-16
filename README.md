# gobrainpool

[![CI](https://github.com/fabianmathias/gobrainpool/actions/workflows/ci.yml/badge.svg)](https://github.com/fabianmathias/gobrainpool/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/fabianmathias/gobrainpool.svg)](https://pkg.go.dev/github.com/fabianmathias/gobrainpool)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

> **This is a hobby project, not an audited cryptography library.**
> Review the code yourself before relying on it for anything that
> actually matters.

Constant-time Brainpool elliptic curves (BP256r1, BP384r1, BP512r1) for
Go, with ECDSA and ECDH on top. Pure Go, no cgo, Go 1.26+.

## Why

Go's standard library has no Brainpool support
([RFC 5639](https://datatracker.ietf.org/doc/html/rfc5639)); this fills
that gap the way `crypto/ecdh` fills it for NIST curves - opaque curve
handles, byte-only keys, no `big.Int` in the public surface.

## Supported curves

| Curve     | Key size | Notes                                   |
|-----------|----------|------------------------------------------|
| BP256r1   | 256-bit  | most common choice, e.g. German eID/PKI |
| BP384r1   | 384-bit  |                                          |
| BP512r1   | 512-bit  |                                          |

## Install

```
go get github.com/fabianmathias/gobrainpool
```

## Usage

```go
import (
	"crypto/sha256"
	"crypto/rand"

	"github.com/fabianmathias/gobrainpool"
)

priv, err := gobrainpool.BP256r1().GenerateKey(rand.Reader)
peer, err := gobrainpool.BP256r1().GenerateKey(rand.Reader)

digest := sha256.Sum256([]byte("message"))
sig, err := gobrainpool.SignASN1(rand.Reader, priv, digest[:])
ok := gobrainpool.VerifyASN1(priv.PublicKey(), digest[:], sig)

shared, err := priv.ECDH(peer.PublicKey())
```

(error handling omitted above for brevity — check every `err` in real code)

Full API on
[pkg.go.dev](https://pkg.go.dev/github.com/fabianmathias/gobrainpool).

Design rationale, algorithm choices and the exact constant-time scope
are in [`doc.go`](doc.go) - read that before depending on this for
anything that matters.

## Testing

Correctness is checked against RFC 7027 known-answer vectors, Project
Wycheproof's ECDSA suites for all three curves (`wycheproof_test.go`),
an independent `math/big` scalar-multiplication reference
(`cast_test.go`), and approved-parameter enforcement
(`indicator_test.go`). CI runs `go vet`, `go test -race`, and `gofmt`
on every push and pull request (see [`ci.yml`](.github/workflows/ci.yml)).

## Security

This is a personal, unpaid side project maintained by one person in
spare time - it has **not** been independently audited or reviewed by
cryptography professionals. Read the code, check the test coverage,
and satisfy yourself it's correct before using it for anything where
being wrong would actually hurt.

Found a vulnerability? Please open an issue or reach out directly
rather than filing a public exploit.

## Contributing

Issues and pull requests are welcome. For anything non-trivial, please open an issue first to discuss the approach.

## License

Apache-2.0 ([LICENSE](LICENSE)). Third-party material in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
