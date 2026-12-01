package pca

import "testing"

func TestP3xDeriveDecideInputNilContext(t *testing.T) {
	_, err := DeriveDecideInput(map[string]any{}, nil)
	if err == nil || err.Error() != "deriveDecideInput: a context is required" {
		t.Fatalf("got %v", err)
	}
}
