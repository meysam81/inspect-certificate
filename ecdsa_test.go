package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
)

// The coordinates must be the minimal big-endian bytes (what big.Int.Bytes
// gave the output before) and must still describe the same point, on every
// curve a certificate can carry.
func TestECDSAXYRoundTrip(t *testing.T) {
	curves := []elliptic.Curve{elliptic.P224(), elliptic.P256(), elliptic.P384(), elliptic.P521()}
	for _, curve := range curves {
		t.Run(curve.Params().Name, func(t *testing.T) {
			size := (curve.Params().BitSize + 7) / 8

			// 20 ordinary keys, then keep going until one has a coordinate
			// with a leading zero byte (about 1 key in 128; P-521's top byte
			// holds a single bit, so there it is about every other key).
			sawShort := false
			for i := 0; i < 20000 && (i < 20 || !sawShort); i++ {
				priv, err := ecdsa.GenerateKey(curve, rand.Reader)
				if err != nil {
					t.Fatalf("GenerateKey() error = %v", err)
				}
				pub := &priv.PublicKey

				x, y, err := ecdsaXY(pub)
				if err != nil {
					t.Fatalf("ecdsaXY() error = %v", err)
				}
				if len(x) < size || len(y) < size {
					sawShort = true
				}
				for name, c := range map[string][]byte{"X": x, "Y": y} {
					if len(c) > 0 && c[0] == 0 {
						t.Fatalf("%s starts with a zero byte: %x", name, c)
					}
					if len(c) > size {
						t.Fatalf("%s is %d bytes, want at most %d", name, len(c), size)
					}
				}

				buf := make([]byte, 1+2*size)
				buf[0] = 4
				copy(buf[1+size-len(x):1+size], x)
				copy(buf[1+2*size-len(y):], y)
				parsed, err := ecdsa.ParseUncompressedPublicKey(curve, buf)
				if err != nil {
					t.Fatalf("ParseUncompressedPublicKey() error = %v", err)
				}
				if !parsed.Equal(pub) {
					t.Fatalf("coordinates do not describe the original key: X=%x Y=%x", x, y)
				}
			}
			if !sawShort {
				t.Fatal("no key with a leading-zero coordinate in 20000 tries")
			}
		})
	}
}
