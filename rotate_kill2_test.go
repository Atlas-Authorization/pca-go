package pca

import (
	"strings"
	"testing"
)

func TestN3xRotPubNilNamesWhatIsMissing(t *testing.T) {
	s, err := rotPub(nil, "ctx", "thing")
	if s != "" || err == nil || err.Error() != "ctx: thing is required" {
		t.Fatalf("%q %v", s, err)
	}
}

func TestN3xRotDelegateRefusesNonArrayCaveats(t *testing.T) {
	a, b, _ := rotKillKeys(t)
	parent := map[string]any{"id": "x", "issuer": a.Public, "holder": b.Public, "caveats": "not-an-array"}
	if _, err := rotDelegate(parent, b.Public, []any{}, b); err == nil {
		t.Fatal("a parent whose caveats are not an array must be refused")
	}
}

func TestN3xRevokeSubtreeRootHolderAndMissingKeys(t *testing.T) {
	a, b, c := rotKillKeys(t)
	root, err := seal(a.Public, b.Public, []any{}, "", "", a, nil)
	if err != nil {
		t.Fatal(err)
	}
	child, err := rotDelegate(root, c.Public, []any{}, b)
	if err != nil {
		t.Fatal(err)
	}
	nk, err := KeyPairFromSeed(fill(32, 4))
	if err != nil {
		t.Fatal(err)
	}
	chain := []any{root, child}
	// the root holder is hop 0: there is no safe ancestor, which is not the same as being absent from the chain
	_, err = RevokeAndReissueSubtree(chain, b.Public, nk, b, RotateOptions{})
	if err == nil || !strings.Contains(err.Error(), "is the root holder") {
		t.Fatalf("root holder: %v", err)
	}
	_, err = RevokeAndReissueSubtree(chain, nk.Public, nk, b, RotateOptions{})
	if err == nil || !strings.Contains(err.Error(), "is not in the chain") {
		t.Fatalf("absent holder: %v", err)
	}
	_, err = RevokeAndReissueSubtree(chain, c.Public, nil, b, RotateOptions{})
	if err == nil || err.Error() != "revokeAndReissueSubtree: newKeyPair is required" {
		t.Fatalf("missing new key: %v", err)
	}
}
