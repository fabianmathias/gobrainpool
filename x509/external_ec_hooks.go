// External elliptic-curve hooks.
//
// These package-level variables are the entire surface area through which
// stdlib-derived files in this fork (parser.go, x509.go, pkcs8.go) gain
// awareness of non-stdlib EC curves. They are nil by default and get
// populated from brainpool.go's init() — meaning none of the stdlib files
// import gobrainpool, and the fork's diff against upstream crypto/x509
// stays minimal.

package x509

import (
	"crypto"
	"encoding/asn1"
)

// parseExternalECPublicKey is consulted from parsePublicKey when a
// SubjectPublicKeyInfo's namedCurve OID is not one of the NIST curves
// recognized by namedCurveFromOID. Returns (nil, nil) if oid is unknown,
// (key, nil) on success, or (nil, err) on parse failure of a known curve.
var parseExternalECPublicKey func(oid asn1.ObjectIdentifier, data []byte) (any, error)

// parseExternalECPrivateKey is consulted from ParsePKCS8PrivateKey for
// EC private keys whose curve OID is not a NIST curve. Same nil-nil
// convention as parseExternalECPublicKey.
var parseExternalECPrivateKey func(oid asn1.ObjectIdentifier, der []byte) (any, error)

// marshalExternalECPublicKey is consulted from marshalPublicKey's default
// branch. Returns (oid, encoded SPKI keyBytes, true) when pub is a
// recognized external EC public key, or (_, _, false) otherwise.
var marshalExternalECPublicKey func(pub any) (oid asn1.ObjectIdentifier, keyBytes []byte, ok bool)

// marshalExternalECPrivateKey is consulted from MarshalPKCS8PrivateKey's
// default branch. Returns (oid, SEC1 ecPrivateKey DER, true, nil) when
// key is a recognized external EC private key. ok=false with err=nil
// means "not my type"; ok=false with err!=nil is a hard failure
// (e.g. unknown curve for a recognized key family).
var marshalExternalECPrivateKey func(key any) (oid asn1.ObjectIdentifier, der []byte, ok bool, err error)

// verifyExternalECSignature is consulted from checkSignature when the
// public key is none of *rsa.PublicKey / *ecdsa.PublicKey / ed25519.PublicKey.
// handled=true means the hook took ownership and the returned err is the
// final result. handled=false means the hook did not recognize pub.
var verifyExternalECSignature func(pub crypto.PublicKey, pubKeyAlgo PublicKeyAlgorithm, signed, signature []byte) (handled bool, err error)

// signingParamsForExternalECKey is consulted from signingParamsForKey's
// default branch to determine the default SignatureAlgorithm for an
// external EC private key. ok=false means the hook did not recognize pub.
var signingParamsForExternalECKey func(pub any) (algo SignatureAlgorithm, ok bool)
