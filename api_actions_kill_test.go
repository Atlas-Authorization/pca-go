package pca

import "testing"

func TestActionTextSizeCheckRefusesLargeText(t *testing.T) {
	lim := ActionImportLimits{maxBytes: 4}
	if err := aimCatch(func() { ActionTextSizeCheck("ab", lim) }); err != nil {
		t.Fatalf("a short text passes: %v", err)
	}
	if err := aimCatch(func() { ActionTextSizeCheck("abcdefgh", lim) }); err == nil {
		t.Fatal("a text over the byte limit must be refused")
	}
}

func aimCatch(f func()) (err error) {
	defer aimRecover(&err)
	f()
	return nil
}
