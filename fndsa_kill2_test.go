package pca

import (
	"math"
	"testing"
)

// A lone continuation byte 0x80 is invalid UTF-8 and becomes U+FFFD, not a raw byte.
func TestN6yFnDsaUTF8LoneContinuationByte(t *testing.T) {
	if got := string(fnDsaUTF8("\x80")); got != "\xEF\xBF\xBD" {
		t.Fatalf("lone 0x80: %q", got)
	}
	if got := string(fnDsaUTF8("a\x80")); got != "a\xEF\xBF\xBD" {
		t.Fatalf("a + 0x80: %q", got)
	}
}

// An unknown alg is a plain (false, nil) before the leaf is canonicalised, so a bad leaf does not surface an error.
func TestN6yVerifyPcaFndsaUnknownAlgBeforeLeaf(t *testing.T) {
	ok, err := VerifyPcaFndsa("bogus-alg", map[string]any{"x": math.NaN()}, "", "", "", "")
	if ok || err != nil {
		t.Fatalf("unknown alg: %v %v", ok, err)
	}
}
