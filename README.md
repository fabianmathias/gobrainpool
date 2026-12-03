# gobrainpool

[![Go Reference](https://pkg.go.dev/badge/github.com/fabianmathias/gobrainpool.svg)](https://pkg.go.dev/github.com/fabianmathias/gobrainpool)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Brainpool elliptic curves for Go: BP256r1, BP384r1 and BP512r1 as defined in
[RFC 5639](https://datatracker.ietf.org/doc/html/rfc5639), with ECDSA and ECDH.
Pure Go, no cgo, Go 1.26+. The standard library has no Brainpool support.

> **Not audited and not externally reviewed.** One maintainer, spare time.
> Read the source and the tests before using this where being wrong would
> actually matter.

```
go get github.com/fabianmathias/gobrainpool
```

```go
curve := gobrainpool.BP256r1() // or BP384r1(), BP512r1()

priv, err := curve.GenerateKey(rand.Reader)
peer, err := curve.GenerateKey(rand.Reader)

digest := sha256.Sum256([]byte("message"))
sig, err := gobrainpool.SignASN1(rand.Reader, priv, digest[:])
ok := gobrainpool.VerifyASN1(priv.PublicKey(), digest[:], sig)

shared, err := priv.ECDH(peer.PublicKey())
```

Private keys are fixed-width big-endian scalars (32, 48 or 64 bytes), public
keys uncompressed SEC1 points, signatures DER.

## Notes

- **Nonce safety does not depend on your RNG.** ECDSA needs a fresh random
  value per signature; using one twice with the same key reveals the key. Both
  signing functions derive it from the key and the digest instead.
  `SignDeterministicASN1` uses no randomness and always returns the same
  signature; `SignASN1` mixes in fresh bytes from its `io.Reader`, so
  signatures differ per call.
- **Signatures are not canonical.** For every valid `(r, s)`, `(r, N-s)` also
  verifies, so one signature has two valid encodings, exactly as in
  `crypto/ecdsa`. Normalize them if you use signatures as map keys or cache
  keys.
- **ECDH output is not a key.** It is the x-coordinate of the shared point:
  structured bytes, not uniformly random. Run it through HKDF first.
- **Constant-time only where it counts.** Timing does not leak the private
  scalar, the signing nonce or the shared x; nothing else is protected. The
  private key sits in memory in plaintext and is never zeroized.
- **Digest length is your choice.** Hashing with SHA-256/384/512 to match the
  curve is what you normally want, but any length is accepted. A digest shorter
  than the curve width lowers the security level.

## Testing

RFC 7027 vectors, Wycheproof's ECDSA suites, an independent `math/big`
scalar-multiplication reference, and a spec-literal RFC 6979 reference.

```
go vet ./...
go test ./...
go test -race ./...
gofmt -l $(git ls-files '*.go' | grep -v '^internal/fiat/')
```

`internal/fiat` holds generated fiat-crypto output committed verbatim, so it is
excluded from the formatting check. Plain `gofmt -l .` lists those six files,
and reformatting them would break the unmodified-redistribution claim in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Security

Report vulnerabilities privately via GitHub Security Advisories, not a public
issue.

## License

Apache-2.0 ([LICENSE](LICENSE)). Third-party material:
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
