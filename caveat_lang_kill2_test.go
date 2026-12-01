package pca

import "testing"

// caveat_lang.go NewChainView: a hop's hash is computed once and then served from the cache.
func TestN1xChainViewHashCached(t *testing.T) {
	old := clCapHash
	defer func() { clCapHash = old }()
	calls := 0
	clCapHash = func(map[string]any) (string, error) { calls++; return "h", nil }
	v := NewChainView(map[string]any{"issuer": "i"}, nil)
	for i := 0; i < 2; i++ {
		if h, err := v.Hash(0); err != nil || h != "h" {
			t.Fatalf("%q %v", h, err)
		}
	}
	if calls != 1 {
		t.Fatalf("hash computed %d times, want 1", calls)
	}
}
