package pca

import "testing"

func TestM5xSlhKeygenSeedLength(t *testing.T) {
	if _, err := SlhDsa128fKeygen(make([]byte, 47)); err == nil || err.Error() != "slhDsa128fKeygen: seed must be 48 bytes" {
		t.Fatalf("128f: %v", err)
	}
	if _, err := SlhDsa256sKeygen(make([]byte, 95)); err == nil || err.Error() != "slhDsa256sKeygen: seed must be 96 bytes" {
		t.Fatalf("256s: %v", err)
	}
}

// Each half of a composite signature must verify on its own: a good ML-DSA half with a corrupt Ed25519 half fails, and vice versa.
func TestM5xCompositeVerifyNeedsBothHalves(t *testing.T) {
	ed, _ := KeyPairFromSeedB64u(b64.EncodeToString(fill(32, 5)))
	ml, _ := MlDsa65Keygen(fill(32, 6))
	msg := []byte("message")
	sig, err := CompositeSign(ed.Seed(), ml.SecretKey, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	edPub, _ := DecodeB64uStrict(ed.Public, 32)
	badEd := append([]byte(nil), sig...)
	badEd[len(badEd)-1] ^= 1
	if CompositeVerify(edPub, ml.PublicKey, msg, badEd, nil) {
		t.Fatal("a corrupt Ed25519 half must fail")
	}
	badMl := append([]byte(nil), sig...)
	badMl[0] ^= 1
	if CompositeVerify(edPub, ml.PublicKey, msg, badMl, nil) {
		t.Fatal("a corrupt ML-DSA half must fail")
	}
}
