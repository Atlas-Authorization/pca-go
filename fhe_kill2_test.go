package pca

import "testing"

func TestN4xFheKeyRefusesShortSecret(t *testing.T) {
	k, pub, err := fheKey([]byte{1, 2, 3})
	if err == nil || k != nil || pub != "" {
		t.Fatalf("got %v %q %v", k, pub, err)
	}
}
