package pca

import "testing"

func TestN2xRevokeMessageRejectsLoneSurrogate(t *testing.T) {
	m, err := RevokeMessage("g\xed\xa0\x80", "c1")
	if err == nil || m != nil {
		t.Fatalf("a lone surrogate must be refused: %q %v", m, err)
	}
	if m, err = RevokeMessage("g1", "c\xed\xa0\x80"); err == nil || m != nil {
		t.Fatalf("a lone surrogate must be refused: %q %v", m, err)
	}
}
