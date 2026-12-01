package pca

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"testing"
)

func TestP4xHashLenAndSuites(t *testing.T) {
	if HashLen["sha256"] != 32 || HashLen["sha384"] != 48 || len(HashLen) != 2 {
		t.Fatalf("%v", HashLen)
	}
	in := []byte("abc")
	w256 := sha256.Sum256(in)
	w384 := sha512.Sum384(in)
	if !bytes.Equal(Sha256(in), w256[:]) || !bytes.Equal(Sha384(in), w384[:]) {
		t.Fatal("Sha256/Sha384")
	}
	for suite, want := range map[string][]byte{"": w256[:], "sha256": w256[:], "sha384": w384[:]} {
		got, err := HashWithSuite(in, suite)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("suite %q: %x %v", suite, got, err)
		}
	}
	got, err := HashWithSuite(in, "sha512")
	if err == nil || got != nil || err.Error() != "hashWithSuite: unknown hash suite" {
		t.Fatalf("unknown suite: %x %v", got, err)
	}
}

func TestP4xUnb64uAcceptsAnyLength(t *testing.T) {
	for in, want := range map[string][]byte{"": {}, "AQ": {1}, "AQI": {1, 2}, "AQID": {1, 2, 3}} {
		got, err := Unb64u(in)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%q: %v %v", in, got, err)
		}
	}
	got, err := Unb64u("AQID=")
	if err == nil || got != nil || err.Error() != "invalid base64url" {
		t.Fatalf("padded: %v %v", got, err)
	}
}

func TestP4xHashCanonicalLenientErrorReturnsNoDigest(t *testing.T) {
	h, err := HashCanonicalLenient(map[string]any{"x": nanForP4x()})
	if err == nil || h != "" {
		t.Fatalf("got %q %v", h, err)
	}
}

func nanForP4x() float64 { z := 0.0; return z / z }
