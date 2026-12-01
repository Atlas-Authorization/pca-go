package pca

import (
	"errors"
	"testing"
)

// The invalid-UTF-8 scan starts at depth 0 and reaches a string 10000 levels down, and it looks at the first element of a slice
// and the first field of a struct.
func TestN6xNormalizeJSONInvalidUTF8ScanDepthAndFirstElement(t *testing.T) {
	var v any = []any{"\xff"}
	for i := 0; i < 4999; i++ {
		v = []any{v}
	}
	if _, err := NormalizeJSON(v); err == nil || err.Error() != "canonicalize: invalid UTF-8" {
		t.Fatalf("deep: %v", err)
	}
	if _, err := NormalizeJSON([]any{"\xff", "ok"}); err == nil || err.Error() != "canonicalize: invalid UTF-8" {
		t.Fatalf("first slice element: %v", err)
	}
	type pair struct{ A, B string }
	if _, err := NormalizeJSON(pair{A: "\xff", B: "ok"}); err == nil || err.Error() != "canonicalize: invalid UTF-8" {
		t.Fatalf("first struct field: %v", err)
	}
}

// An unknown key-pair family is refused with ErrUnsupportedSigner.
func TestN6xGeneratePqKeyPairUnknownFamily(t *testing.T) {
	kp, err := GeneratePqKeyPair("no-such-family")
	if kp != nil || !errors.Is(err, ErrUnsupportedSigner) {
		t.Fatalf("got %v, %v", kp, err)
	}
}
