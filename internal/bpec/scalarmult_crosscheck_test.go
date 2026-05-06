package bpec

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"testing"
)

// affPt is an affine point over GF(p), or the point at infinity when inf=true.
type affPt struct {
	x, y *big.Int
	inf  bool
}

// affAdd returns P1+P2 on y²=x³+ax+b over GF(prime) using the standard
// affine chord-and-tangent law. Not constant-time — test use only.
func affAdd(p1, p2 affPt, a, prime *big.Int) affPt {
	if p1.inf {
		return p2
	}
	if p2.inf {
		return p1
	}
	if p1.x.Cmp(p2.x) == 0 {
		if p1.y.Cmp(p2.y) != 0 {
			return affPt{inf: true}
		}
		return affDbl(p1, a, prime)
	}
	dy := new(big.Int).Sub(p2.y, p1.y)
	dx := new(big.Int).Sub(p2.x, p1.x)
	lam := new(big.Int).ModInverse(dx, prime)
	lam.Mul(lam, dy)
	lam.Mod(lam, prime)
	x3 := new(big.Int).Mul(lam, lam)
	x3.Sub(x3, p1.x)
	x3.Sub(x3, p2.x)
	x3.Mod(x3, prime)
	y3 := new(big.Int).Sub(p1.x, x3)
	y3.Mul(y3, lam)
	y3.Sub(y3, p1.y)
	y3.Mod(y3, prime)
	return affPt{x: x3, y: y3}
}

// affDbl returns 2P.
func affDbl(p1 affPt, a, prime *big.Int) affPt {
	if p1.inf {
		return p1
	}
	num := new(big.Int).Mul(p1.x, p1.x)
	num.Mul(num, big.NewInt(3))
	num.Add(num, a)
	den := new(big.Int).Lsh(p1.y, 1)
	lam := new(big.Int).ModInverse(den, prime)
	lam.Mul(lam, num)
	lam.Mod(lam, prime)
	x3 := new(big.Int).Mul(lam, lam)
	x3.Sub(x3, new(big.Int).Lsh(p1.x, 1))
	x3.Mod(x3, prime)
	y3 := new(big.Int).Sub(p1.x, x3)
	y3.Mul(y3, lam)
	y3.Sub(y3, p1.y)
	y3.Mod(y3, prime)
	return affPt{x: x3, y: y3}
}

// affScalarMult computes k·P via right-to-left double-and-add.
// Algorithm and data structures are entirely independent from bpec's
// 4-bit window over projective Montgomery coordinates.
func affScalarMult(P affPt, k, a, prime *big.Int) affPt {
	result := affPt{inf: true}
	addend := P
	for i := 0; i < k.BitLen(); i++ {
		if k.Bit(i) == 1 {
			result = affAdd(result, addend, a, prime)
		}
		addend = affDbl(addend, a, prime)
	}
	return result
}

// checkCurveParams holds the parameters needed for one cross-check run.
type checkCurveParams struct {
	name           string
	size           int
	p, a, gx, gy   []byte
	n              []byte
	scalarBaseMult func(k []byte) ([]byte, error)
}

// TestScalarMult_CrossCheckReference checks ScalarBaseMult for 200 random
// scalars and a set of fixed boundary values against an independent
// reference: affine double-and-add over math/big with the raw RFC 5639
// curve parameters. The two paths share no arithmetic code.
//
// The RFC 7027 test vectors provide only 2 known-correct (k, k·G) pairs
// per curve — enough to catch gross parameter bugs, but not enough to
// exercise the 4-bit window algorithm across the full scalar range.
// This test is the missing coverage.
func TestScalarMult_CrossCheckReference(t *testing.T) {
	curves := []checkCurveParams{
		{
			name: "bp256r1",
			size: 32,
			p:    bp256PBE[:],
			a:    bp256ABE[:],
			gx:   bp256GxBE[:],
			gy:   bp256GyBE[:],
			n:    bp256NBE[:],
			scalarBaseMult: func(k []byte) ([]byte, error) {
				p := new(BP256Point)
				if _, err := p.ScalarBaseMult(k); err != nil {
					return nil, err
				}
				return p.Bytes(), nil
			},
		},
		{
			name: "bp384r1",
			size: 48,
			p:    bp384PBE[:],
			a:    bp384ABE[:],
			gx:   bp384GxBE[:],
			gy:   bp384GyBE[:],
			n:    bp384NBE[:],
			scalarBaseMult: func(k []byte) ([]byte, error) {
				p := new(BP384Point)
				if _, err := p.ScalarBaseMult(k); err != nil {
					return nil, err
				}
				return p.Bytes(), nil
			},
		},
		{
			name: "bp512r1",
			size: 64,
			p:    bp512PBE[:],
			a:    bp512ABE[:],
			gx:   bp512GxBE[:],
			gy:   bp512GyBE[:],
			n:    bp512NBE[:],
			scalarBaseMult: func(k []byte) ([]byte, error) {
				p := new(BP512Point)
				if _, err := p.ScalarBaseMult(k); err != nil {
					return nil, err
				}
				return p.Bytes(), nil
			},
		},
	}

	for _, c := range curves {
		c := c
		t.Run(c.name, func(t *testing.T) {
			prime := new(big.Int).SetBytes(c.p)
			a := new(big.Int).SetBytes(c.a)
			n := new(big.Int).SetBytes(c.n)
			G := affPt{
				x: new(big.Int).SetBytes(c.gx),
				y: new(big.Int).SetBytes(c.gy),
			}

			check := func(label string, k *big.Int) {
				t.Helper()
				kBytes := make([]byte, c.size)
				k.FillBytes(kBytes)

				got, err := c.scalarBaseMult(kBytes)
				if err != nil {
					t.Fatalf("%s: ScalarBaseMult: %v", label, err)
				}
				if got[0] != 0x04 || len(got) != 1+2*c.size {
					t.Fatalf("%s: unexpected output length %d", label, len(got))
				}
				gotX := new(big.Int).SetBytes(got[1 : 1+c.size])
				gotY := new(big.Int).SetBytes(got[1+c.size:])

				ref := affScalarMult(G, k, a, prime)
				if ref.inf {
					t.Fatalf("%s: reference returned infinity for k in [1,N-1]", label)
				}
				if gotX.Cmp(ref.x) != 0 || gotY.Cmp(ref.y) != 0 {
					t.Errorf("%s k=%x:\n prod: (%x,\n       %x)\n ref:  (%x,\n       %x)",
						label, k, gotX, gotY, ref.x, ref.y)
				}
			}

			// Boundary values.
			for _, tc := range []struct {
				label string
				k     *big.Int
			}{
				{"k=1", big.NewInt(1)},
				{"k=2", big.NewInt(2)},
				{"k=3", big.NewInt(3)},
				{"k=15", big.NewInt(15)},
				{"k=16", big.NewInt(16)},
				{"k=17", big.NewInt(17)},
				{"k=N/2", new(big.Int).Rsh(n, 1)},
				{"k=N-2", new(big.Int).Sub(n, big.NewInt(2))},
				{"k=N-1", new(big.Int).Sub(n, big.NewInt(1))},
			} {
				check(tc.label, tc.k)
			}

			// 200 random scalars in [1, N-1].
			nRange := new(big.Int).Sub(n, big.NewInt(1))
			for i := 0; i < 200; i++ {
				k, err := rand.Int(rand.Reader, nRange)
				if err != nil {
					t.Fatal(err)
				}
				k.Add(k, big.NewInt(1))
				check(fmt.Sprintf("random[%d]", i), k)
			}
		})
	}
}
