// Package gobrainpool implements the Brainpool elliptic curves BP256r1,
// BP384r1 and BP512r1 from RFC 5639, with ECDSA signing, verification and
// ECDH on top. Go's standard library has no Brainpool support; this fills that
// gap with the shape of crypto/ecdh: opaque curve handles, byte-only keys, no
// big.Int on the API surface. Neither audited nor externally reviewed.
//
// Curve is a handle from [BP256r1], [BP384r1] or [BP512r1]; keys are built only
// through its GenerateKey, NewPrivateKey or NewPublicKey. Private keys serialize
// as a fixed-width big-endian scalar, public keys as an uncompressed SEC1 point
// (NewPublicKey also takes the compressed forms). *PrivateKey satisfies
// crypto.Signer.
//
//	curve := gobrainpool.BP256r1()
//
//	priv, err := curve.GenerateKey(rand.Reader)
//	peer, err := curve.GenerateKey(rand.Reader)
//
//	digest := sha256.Sum256([]byte("message"))
//	sig, err := gobrainpool.SignASN1(rand.Reader, priv, digest[:])
//	ok := gobrainpool.VerifyASN1(priv.PublicKey(), digest[:], sig)
//
//	shared, err := priv.ECDH(peer.PublicKey())
//
// # Signatures
//
// ECDSA needs a fresh random value for every signature. Using one twice with the
// same key lets anyone recover the key, so neither signing function takes it
// straight from the random source: both derive it from the private key and the
// digest. [SignDeterministicASN1] therefore needs no randomness at all and
// returns the same signature every time. [SignASN1] and [PrivateKey.Sign] mix in
// bytes from their io.Reader on top, so every signature differs.
//
// The caller hashes the message; these functions take the digest. Any digest
// length is accepted and read the way crypto/ecdsa reads it. Matching the
// curve's own width is what you normally want, since a shorter digest caps the
// security level.
//
// A signature is the pair (r, s), and for every valid pair the pair (r, N-s)
// verifies too. The same signature over the same message thus has two valid
// encodings, as in crypto/ecdsa. Normalize to one form yourself if you use
// signatures as map keys or cache keys. Verification enforces strict DER and
// rejects components outside [1, N-1].
//
// ECDH returns the affine x-coordinate of priv·peer as a fixed-width big-endian
// slice. Those bytes are structured, not uniformly random, so they are not a key
// yet: run them through a KDF such as HKDF.
//
// # Timing behaviour
//
// An attacker who can measure how long an operation takes, or which memory it
// touches, may recover the secret it used. For the private scalar, the signing
// nonce and the shared ECDH x, the implementation does not give that away: field
// arithmetic is fixed-width Montgomery code, point addition uses the complete
// formulas of Renes-Costello-Batina (2015), and scalar multiplication runs a
// fixed 4-bit window with a table lookup that reads every entry. The work done
// depends on the curve, never on the scalar.
//
// Nothing else is protected. Invalid inputs and error paths may behave
// differently, and verification only ever handles public values.
//
// Out of scope: private keys are never zeroized, so guard core dumps and swap;
// there is no defense against fault injection or power analysis; and nothing
// checks that the caller's io.Reader is a real CSPRNG.
//
// Curve parameters are the RFC 5639 section 3 values, tested against the RFC
// 7027 vectors and an independent math/big scalar multiplication.
package gobrainpool
