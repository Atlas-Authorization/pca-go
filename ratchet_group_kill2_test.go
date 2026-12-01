package pca

import "testing"

func TestN3xDecodeScalarMessageForBadEncoding(t *testing.T) {
	want := "decodeScalar: not a canonical 32-byte base64url string"
	// a string of the wrong length: ok is true, the strict decode fails
	if _, err := rDecodeScalar("AAAA"); err == nil || err.Error() != want {
		t.Fatalf("short string: %v", err)
	}
	if _, err := rDecodeScalar(5); err == nil || err.Error() != want {
		t.Fatalf("non-string: %v", err)
	}
}
