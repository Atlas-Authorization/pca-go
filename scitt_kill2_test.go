package pca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"math/big"
	"testing"
)

func TestN4yScittConsistencyRootsMustBe32Bytes(t *testing.T) {
	short := make([]byte, 31)
	// equal trees: both roots 31 bytes and equal, an empty path
	if ScittVerifyConsistencyPath(2, 2, short, short, nil) {
		t.Error("31-byte roots verified")
	}
	// only the first root is short, yet it would fold to the second root
	c := make([]byte, 32)
	c[0] = 7
	second := ScittNodeHash(short, c)
	if ScittVerifyConsistencyPath(1, 2, short, second, [][]byte{c}) {
		t.Error("a 31-byte first root verified")
	}
}

func TestN4yScittEs256SignerKeyChecks(t *testing.T) {
	noD := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256()}}
	if out, err := scSignBytes(ScittAlgES256, noD, []byte("m")); err == nil || out != nil || err.Error() != "scitt: ES256 needs a P-256 private key" {
		t.Errorf("nil D: %v %v", out, err)
	}
	wrong := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P384()}, D: big.NewInt(1)}
	if out, err := scSignBytes(ScittAlgES256, wrong, []byte("m")); err == nil || out != nil || err.Error() != "scitt: ES256 needs a P-256 private key" {
		t.Errorf("P-384: %v %v", out, err)
	}
}
