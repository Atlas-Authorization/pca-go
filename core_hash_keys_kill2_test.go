package pca

import (
	"math"
	"testing"
)

func TestL4HashCanonicalLenientRefusesNaN(t *testing.T) {
	if _, err := HashCanonicalLenient(math.NaN()); err == nil || err.Error() != "canonicalize: value has no stable encoding" {
		t.Fatalf("got %v", err)
	}
	if h, err := HashCanonicalLenient("a"); err != nil || h == "" {
		t.Fatalf("a string has a stable encoding: %q %v", h, err)
	}
}

func TestL4StrictNumberErrorReasons(t *testing.T) {
	for v, want := range map[float64]string{math.NaN(): "non-finite number", math.Inf(1): "non-finite number", math.Inf(-1): "non-finite number", 1: "", 0: ""} {
		if got := StrictNumberError(v); got != want {
			t.Fatalf("%v: got %q want %q", v, got, want)
		}
	}
	if got := StrictNumberError(math.Copysign(0, -1)); got != "negative zero" {
		t.Fatalf("got %q", got)
	}
}
