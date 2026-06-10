// Brainpool curve wiring for this fork.
//
// The stdlib crypto/x509 files in this fork only contain six generic hook
// variables (parseExternalECPublicKey, parseExternalECPrivateKey,
// marshalExternalECPublicKey, marshalExternalECPrivateKey,
// verifyExternalECSignature, signingParamsForExternalECKey; declared in
// external_ec_hooks.go) plus the call sites that consult them. None of
// those files import gobrainpool. All Brainpool-specific knowledge —
// OIDs, key types, signature verification, hash-to-curve pairing — lives
// in this file and is registered via init().
//
// Result: the diff against upstream crypto/x509 stays minimal and Brainpool
// support is fully isolated to this single file plus brainpool_test.go.

package x509

import (
	"crypto"
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/fabianmathias/gobrainpool"
)

// Brainpool curve OIDs from RFC 5639, registered under
// 1.3.36.3.3.2.8.1.1 (ecStdCurvesAndGeneration.ellipticCurve.versionOne).
// Only the random (r1) variants are supported.
var (
	oidNamedCurveBP256r1 = asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 7}
	oidNamedCurveBP384r1 = asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 11}
	oidNamedCurveBP512r1 = asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 13}
)

func brainpoolCurveFromOID(oid asn1.ObjectIdentifier) *gobrainpool.Curve {
	switch {
	case oid.Equal(oidNamedCurveBP256r1):
		return gobrainpool.BP256r1()
	case oid.Equal(oidNamedCurveBP384r1):
		return gobrainpool.BP384r1()
	case oid.Equal(oidNamedCurveBP512r1):
		return gobrainpool.BP512r1()
	}
	return nil
}

func oidFromBrainpoolCurve(c *gobrainpool.Curve) (asn1.ObjectIdentifier, bool) {
	switch c {
	case gobrainpool.BP256r1():
		return oidNamedCurveBP256r1, true
	case gobrainpool.BP384r1():
		return oidNamedCurveBP384r1, true
	case gobrainpool.BP512r1():
		return oidNamedCurveBP512r1, true
	}
	return nil, false
}

func brainpoolDefaultSigAlgo(c *gobrainpool.Curve) (SignatureAlgorithm, bool) {
	switch c.BitSize() {
	case 256:
		return ECDSAWithSHA256, true
	case 384:
		return ECDSAWithSHA384, true
	case 512:
		return ECDSAWithSHA512, true
	}
	return 0, false
}

// parseBrainpoolECPrivateKey parses a SEC1 / RFC 5915 ecPrivateKey whose
// curve is one of the Brainpool curves. Mirrors parseECPrivateKey but
// returns a *gobrainpool.PrivateKey.
func parseBrainpoolECPrivateKey(curve *gobrainpool.Curve, der []byte) (*gobrainpool.PrivateKey, error) {
	var privKey ecPrivateKey
	if _, err := asn1.Unmarshal(der, &privKey); err != nil {
		return nil, errors.New("x509: failed to parse Brainpool EC private key: " + err.Error())
	}
	if privKey.Version != ecPrivKeyVersion {
		return nil, fmt.Errorf("x509: unknown EC private key version %d", privKey.Version)
	}

	size := curve.ByteSize()
	scalar := make([]byte, size)

	// Tolerate leading-zero-padded and leading-zero-stripped encodings,
	// matching the RFC 5915 leniency applied to the NIST curves.
	raw := privKey.PrivateKey
	for len(raw) > size {
		if raw[0] != 0 {
			return nil, errors.New("x509: invalid Brainpool private key length")
		}
		raw = raw[1:]
	}
	copy(scalar[size-len(raw):], raw)

	return curve.NewPrivateKey(scalar)
}

func marshalBrainpoolECPrivateKeyWithOID(key *gobrainpool.PrivateKey, oid asn1.ObjectIdentifier) ([]byte, error) {
	return asn1.Marshal(ecPrivateKey{
		Version:       ecPrivKeyVersion,
		PrivateKey:    key.Bytes(),
		NamedCurveOID: oid,
		PublicKey:     asn1.BitString{Bytes: key.PublicKey().Bytes()},
	})
}

// init wires the generic external-EC hooks declared in
// brainpool_hooks.go to Brainpool-specific implementations. Doing this
// from init keeps the stdlib-derived files free of any gobrainpool import.
func init() {
	parseExternalECPublicKey = func(oid asn1.ObjectIdentifier, data []byte) (any, error) {
		curve := brainpoolCurveFromOID(oid)
		if curve == nil {
			return nil, nil
		}
		return curve.NewPublicKey(data)
	}

	parseExternalECPrivateKey = func(oid asn1.ObjectIdentifier, der []byte) (any, error) {
		curve := brainpoolCurveFromOID(oid)
		if curve == nil {
			return nil, nil
		}
		return parseBrainpoolECPrivateKey(curve, der)
	}

	marshalExternalECPublicKey = func(pub any) (asn1.ObjectIdentifier, []byte, bool) {
		bp, ok := pub.(*gobrainpool.PublicKey)
		if !ok {
			return nil, nil, false
		}
		oid, ok := oidFromBrainpoolCurve(bp.Curve())
		if !ok {
			return nil, nil, false
		}
		return oid, bp.Bytes(), true
	}

	marshalExternalECPrivateKey = func(key any) (asn1.ObjectIdentifier, []byte, bool, error) {
		bp, ok := key.(*gobrainpool.PrivateKey)
		if !ok {
			return nil, nil, false, nil
		}
		oid, ok := oidFromBrainpoolCurve(bp.Curve())
		if !ok {
			return nil, nil, false, errors.New("x509: unknown Brainpool curve while marshaling to PKCS#8")
		}
		der, err := marshalBrainpoolECPrivateKeyWithOID(bp, nil)
		if err != nil {
			return nil, nil, false, errors.New("x509: failed to marshal Brainpool EC private key while building PKCS#8: " + err.Error())
		}
		return oid, der, true, nil
	}

	verifyExternalECSignature = func(pub crypto.PublicKey, pubKeyAlgo PublicKeyAlgorithm, signed, signature []byte) (handled bool, err error) {
		bp, ok := pub.(*gobrainpool.PublicKey)
		if !ok {
			return false, nil
		}
		if pubKeyAlgo != ECDSA {
			return true, signaturePublicKeyAlgoMismatchError(pubKeyAlgo, pub)
		}
		if !gobrainpool.VerifyASN1(bp, signed, signature) {
			return true, errors.New("x509: ECDSA verification failure")
		}
		return true, nil
	}

	signingParamsForExternalECKey = func(pub any) (SignatureAlgorithm, bool) {
		bp, ok := pub.(*gobrainpool.PublicKey)
		if !ok {
			return 0, false
		}
		return brainpoolDefaultSigAlgo(bp.Curve())
	}
}
