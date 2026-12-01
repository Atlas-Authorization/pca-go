package pca

import (
	"crypto/ed25519"
	"strings"
	"testing"

	ed "filippo.io/edwards25519"
)

func TestP2xVerifyAllowTokenFailsClosedOnAPanic(t *testing.T) {
	seed := n2yBytes(5, 32)
	gk := n2yBytes(3, 32)
	msg := []byte("m")
	tok, err := IssueAllowToken(seed, IssueAllowOptions{Message: msg, GroupPublicKey: gk})
	if err != nil {
		t.Fatal(err)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if ok, reason := VerifyAllowToken(tok, pub, gk, msg, 1); !ok || reason != "" {
		t.Fatalf("the token verifies before the seam: %v %q", ok, reason)
	}
	old := frostActionDigestFn
	frostActionDigestFn = func([]byte) string { panic("boom") }
	defer func() { frostActionDigestFn = old }()
	ok, reason := VerifyAllowToken(tok, pub, gk, msg, 1)
	if ok || !strings.HasPrefix(reason, "allow token verification error (fail closed): ") {
		t.Fatalf("got %v %q", ok, reason)
	}
}

func TestP2xVerifySignerPoPFailsClosedOnAPanic(t *testing.T) {
	gk := n2yBytes(3, 32)
	pop, err := CreateSignerPoP(1, n2yBytes(5, 32), gk, n2yBytes(9, 64))
	if err != nil {
		t.Fatal(err)
	}
	if !VerifySignerPoP(pop, gk) {
		t.Fatal("the proof verifies before the seam")
	}
	old := frostPopH2S
	frostPopH2S = func([]byte) *ed.Scalar { panic("boom") }
	defer func() { frostPopH2S = old }()
	if VerifySignerPoP(pop, gk) {
		t.Fatal("a panic inside verification is a refusal")
	}
}
