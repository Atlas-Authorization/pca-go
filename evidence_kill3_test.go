package pca

import (
	"math"
	"testing"
)

func TestM5xEvidGetStringMembers(t *testing.T) {
	if got := evidGet("abc", "x"); got != evidUndef {
		t.Fatalf("a string has no member x: %v", got)
	}
	if n, _ := jsNum(evidGet("abc", "length")); n != 3 {
		t.Fatalf("length: %v", n)
	}
}

func TestM5xEvidRdNullRaises(t *testing.T) {
	for name, o := range map[string]any{"null": nil, "undefined": evidUndef} {
		_, err := evidTry(func() any { return evidRd(o, "k") })
		if err == nil {
			t.Fatalf("%s: reading a member must raise", name)
		}
	}
	if _, err := evidTry(func() any { return evidRd(map[string]any{"k": 1.0}, "k") }); err != nil {
		t.Fatal(err)
	}
}

func TestM5xEvidPlainNumbers(t *testing.T) {
	if got := evidPlain(math.NaN()); got != nil {
		t.Fatalf("NaN: %v", got)
	}
	if got := evidPlain(math.Inf(1)); got != nil {
		t.Fatalf("Inf: %v", got)
	}
	if got := evidPlain(1.5); got != jsNumber(1.5) {
		t.Fatalf("1.5: %#v", got)
	}
}
