package gobrainpool

import (
	"io"
)

// rngDRBGSeedLen is the entropy input length for the random-source wrapper.
// SP 800-90A §8.6.7 asks entropy_input + nonce to supply at least
// 1.5×security_strength bits when no separate nonce is used. For SHA-512
// HMAC-DRBG (max security_strength = 256 bits) that is 384 bits = 48 bytes,
// which also covers the 192-bit and 128-bit cases. The same 48-byte seed works
// for all curves; the underlying DRBG hash differs per curve (see curveHash).
const rngDRBGSeedLen = 48

// newRNGDRBG reads a seed from r and instantiates an SP 800-90A HMAC-DRBG
// matched to the curve (SHA-256 / SHA-384 / SHA-512 for BP256r1 / BP384r1 /
// BP512r1). The instance is configured for generate()-only use: nBE is left
// nil and allowNext is false, so next() panics on this instance. See
// hmacDRBG.next.
//
// Everything in this package that needs random bytes goes through a DRBG
// rather than reading the caller's Reader directly, so the primitives always
// consume a well-defined construction. The DRBG does NOT add entropy: a
// caller who controls the Reader fully determines the output. It provides a
// uniform stream at the crypto boundary, and the entropy guarantee rests
// entirely on the Reader. The default is crypto/rand, which is the OS CSPRNG.
//
// Same role as stdlib crypto/internal/fips140/drbg/rand.go, though the
// standard library uses AES-CTR_DRBG there. HMAC_DRBG is an equally valid
// SP 800-90A mechanism and keeps the code symmetric with the ECDSA nonce path.
func newRNGDRBG(r io.Reader, c *Curve) (*hmacDRBG, error) {
	newHash, err := curveHash(c)
	if err != nil {
		return nil, err
	}
	var seed [rngDRBGSeedLen]byte
	if _, err := io.ReadFull(r, seed[:]); err != nil {
		return nil, err
	}
	drbg := newPlainHMACDRBG(newHash, seed[:], nil, nil, 1, nil)
	// The DRBG retains its own internal state derived from seed; the raw
	// seed is no longer needed and is wiped to limit in-memory residence of
	// the entropy block.
	clear(seed[:])
	return drbg, nil
}
