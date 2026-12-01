package pca

import "testing"

func TestM1xWithReceiptReturnsTheSigningError(t *testing.T) {
	key, err := KeyPairFromSeed(fill(32, 5))
	if err != nil {
		t.Fatal(err)
	}
	out, err := WithReceipt(undoKillRec("a", 0), "applied", "\xed\xa0\x80", 1, key)
	if err == nil || out != nil {
		t.Fatalf("an unsignable note must fail: %v %v", out, err)
	}
}
