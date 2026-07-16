package x509

import (
	"crypto/rand"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/fabianmathias/gobrainpool"
)

// TestBrainpoolSelfSignedRoundtrip exercises the fork's end-to-end path for
// each Brainpool curve: generate a key, build a self-signed root via
// CreateCertificate, re-parse it, confirm the parsed public key round-trips,
// and finally verify the chain with a CertPool. This touches every wall we
// added Brainpool cases to (marshalPublicKey, signingParamsForKey,
// signTBS → checkSignature, parsePublicKey, CheckSignatureFrom in Verify).
func TestBrainpoolSelfSignedRoundtrip(t *testing.T) {
	for _, tc := range []struct {
		name  string
		curve *gobrainpool.Curve
	}{
		{"BP256r1", gobrainpool.BP256r1()},
		{"BP384r1", gobrainpool.BP384r1()},
		{"BP512r1", gobrainpool.BP512r1()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			priv, err := tc.curve.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}

			tmpl := &Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "gobrainpool-x509 test " + tc.curve.Name()},
				NotBefore:             time.Now().Add(-time.Hour),
				NotAfter:              time.Now().Add(time.Hour),
				KeyUsage:              KeyUsageCertSign | KeyUsageDigitalSignature,
				IsCA:                  true,
				BasicConstraintsValid: true,
			}

			der, err := CreateCertificate(rand.Reader, tmpl, tmpl, priv.PublicKey(), priv)
			if err != nil {
				t.Fatalf("CreateCertificate: %v", err)
			}

			cert, err := ParseCertificate(der)
			if err != nil {
				t.Fatalf("ParseCertificate: %v", err)
			}

			parsedPub, ok := cert.PublicKey.(*gobrainpool.PublicKey)
			if !ok {
				t.Fatalf("parsed PublicKey is %T, want *gobrainpool.PublicKey", cert.PublicKey)
			}
			if parsedPub.Curve() != tc.curve {
				t.Fatalf("parsed curve %s, want %s", parsedPub.Curve().Name(), tc.curve.Name())
			}
			if !parsedPub.Equal(priv.PublicKey()) {
				t.Fatalf("parsed public key does not match signer")
			}

			if err := cert.CheckSignatureFrom(cert); err != nil {
				t.Fatalf("CheckSignatureFrom self: %v", err)
			}

			pool := NewCertPool()
			pool.AddCert(cert)
			if _, err := cert.Verify(VerifyOptions{Roots: pool}); err != nil {
				t.Fatalf("Verify: %v", err)
			}
		})
	}
}

// TestBrainpoolPKCS8Roundtrip checks that MarshalPKCS8PrivateKey and
// ParsePKCS8PrivateKey produce structurally equal keys for each curve.
func TestBrainpoolPKCS8Roundtrip(t *testing.T) {
	for _, c := range []*gobrainpool.Curve{
		gobrainpool.BP256r1(),
		gobrainpool.BP384r1(),
		gobrainpool.BP512r1(),
	} {
		t.Run(c.Name(), func(t *testing.T) {
			priv, err := c.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			der, err := MarshalPKCS8PrivateKey(priv)
			if err != nil {
				t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
			}
			got, err := ParsePKCS8PrivateKey(der)
			if err != nil {
				t.Fatalf("ParsePKCS8PrivateKey: %v", err)
			}
			gotPriv, ok := got.(*gobrainpool.PrivateKey)
			if !ok {
				t.Fatalf("got %T, want *gobrainpool.PrivateKey", got)
			}
			if !gotPriv.Equal(priv) {
				t.Fatalf("round-tripped key differs from original")
			}
		})
	}
}

// TestBrainpoolPKIXPublicKeyRoundtrip exercises the standalone SubjectPublicKeyInfo
// helpers used by certificate, CSR, and application-level key exchange code.
func TestBrainpoolPKIXPublicKeyRoundtrip(t *testing.T) {
	for _, c := range []*gobrainpool.Curve{
		gobrainpool.BP256r1(),
		gobrainpool.BP384r1(),
		gobrainpool.BP512r1(),
	} {
		t.Run(c.Name(), func(t *testing.T) {
			priv, err := c.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}

			der, err := MarshalPKIXPublicKey(priv.PublicKey())
			if err != nil {
				t.Fatalf("MarshalPKIXPublicKey: %v", err)
			}
			got, err := ParsePKIXPublicKey(der)
			if err != nil {
				t.Fatalf("ParsePKIXPublicKey: %v", err)
			}
			gotPub, ok := got.(*gobrainpool.PublicKey)
			if !ok {
				t.Fatalf("got %T, want *gobrainpool.PublicKey", got)
			}
			if !gotPub.Equal(priv.PublicKey()) {
				t.Fatal("round-tripped public key differs from original")
			}
		})
	}
}

// TestBrainpoolCSRRoundtrip covers CSR creation, parsing, public-key decoding,
// and signature verification for each supported Brainpool curve.
func TestBrainpoolCSRRoundtrip(t *testing.T) {
	for _, c := range []*gobrainpool.Curve{
		gobrainpool.BP256r1(),
		gobrainpool.BP384r1(),
		gobrainpool.BP512r1(),
	} {
		t.Run(c.Name(), func(t *testing.T) {
			priv, err := c.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}

			der, err := CreateCertificateRequest(rand.Reader, &CertificateRequest{
				Subject:  pkix.Name{CommonName: "gobrainpool CSR " + c.Name()},
				DNSNames: []string{"example.test"},
			}, priv)
			if err != nil {
				t.Fatalf("CreateCertificateRequest: %v", err)
			}
			csr, err := ParseCertificateRequest(der)
			if err != nil {
				t.Fatalf("ParseCertificateRequest: %v", err)
			}
			gotPub, ok := csr.PublicKey.(*gobrainpool.PublicKey)
			if !ok {
				t.Fatalf("parsed PublicKey is %T, want *gobrainpool.PublicKey", csr.PublicKey)
			}
			if !gotPub.Equal(priv.PublicKey()) {
				t.Fatal("CSR public key differs from signer")
			}
			if err := csr.CheckSignature(); err != nil {
				t.Fatalf("CheckSignature: %v", err)
			}
			if len(csr.DNSNames) != 1 || csr.DNSNames[0] != "example.test" {
				t.Fatalf("DNSNames = %v, want [example.test]", csr.DNSNames)
			}
		})
	}
}
