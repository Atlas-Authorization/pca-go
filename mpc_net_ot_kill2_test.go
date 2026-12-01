package pca

import "testing"

func TestN3zMpcUnb64ZeroLengthIsAnExactLength(t *testing.T) {
	if b, err := mpcUnb64("AAAA", 0); b != nil || err == nil || err.Error() != "bad length" {
		t.Errorf("three bytes are not zero bytes: %v %v", b, err)
	}
	if b, err := mpcUnb64("", 0); err != nil || len(b) != 0 {
		t.Errorf("an empty string is zero bytes: %v %v", b, err)
	}
}
