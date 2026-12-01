package pca

import (
	"math"
	"testing"
)

func p4xThrown(f func()) (msg string, threw bool) {
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(ixThrow)
			if !ok {
				panic(r)
			}
			msg, threw = e.msg, true
		}
	}()
	f()
	return "", false
}

func TestP4xIxFRefusesNonNumbers(t *testing.T) {
	if msg, threw := p4xThrown(func() { ixF("1") }); !threw || msg != "not a number" {
		t.Fatalf("got %q %v", msg, threw)
	}
	if ixF(2.5) != 2.5 {
		t.Fatal("a number reads as itself")
	}
}

func TestP4xIxHashCanonThrowsOnUncanonicalizable(t *testing.T) {
	if _, threw := p4xThrown(func() { ixHashCanon(math.NaN()) }); !threw {
		t.Fatal("a non-finite number has no canonical form")
	}
	if _, threw := p4xThrown(func() { ixHashCanon(map[string]any{"a": 1.0}) }); threw {
		t.Fatal("a plain tree hashes")
	}
}
