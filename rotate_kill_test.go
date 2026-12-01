package pca

import (
	"strings"
	"testing"
)

func rotKillKeys(t *testing.T) (*KeyPair, *KeyPair, *KeyPair) {
	t.Helper()
	a, err1 := KeyPairFromSeed(fill(32, 1))
	b, err2 := KeyPairFromSeed(fill(32, 2))
	c, err3 := KeyPairFromSeed(fill(32, 3))
	if err1 != nil || err2 != nil || err3 != nil {
		t.Fatal(err1, err2, err3)
	}
	return a, b, c
}

func TestRotateKillPrincipalRefusesAMissingHolderKey(t *testing.T) {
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
	_, err = RotatePrincipalKey([]any{root, child}, a, nk, []*KeyPair{nil}, RotateOptions{})
	if err == nil || !strings.Contains(err.Error(), "holderSecret for hop 1 is required") {
		t.Fatalf("a missing holder key is named as such: %v", err)
	}
}

func TestRotateKillDelegateHolderPqCommitment(t *testing.T) {
	a, b, _ := rotKillKeys(t)
	mk := func(pq any) map[string]any {
		return map[string]any{"id": "x", "issuer": a.Public, "holder": b.Public, "caveats": []any{}, "holder_pq": pq}
	}
	if _, err := rotDelegate(mk(nil), b.Public, []any{}, b); err != nil {
		t.Fatalf("a null holder_pq is simply absent: %v", err)
	}
	kept, err := rotDelegate(mk("pq-commit"), b.Public, []any{}, b)
	if err != nil || kept["holder_pq"] != "pq-commit" {
		t.Fatalf("an unchanged holder keeps its commitment: %v %v", kept, err)
	}
	if _, err := rotDelegate(mk(5), b.Public, []any{}, b); err == nil {
		t.Fatal("a non-string holder_pq is refused")
	}
	if _, err := rotDelegate(mk(""), b.Public, []any{}, b); err == nil {
		t.Fatal("an empty holder_pq is refused")
	}
}

func TestRotateKillApplyRotationCapIdsMustBeAnArray(t *testing.T) {
	_, err := ApplyRotation(nil, map[string]any{"capIds": "not-an-array"}, nil)
	if err == nil || err.Error() != "applyRotation: capIds must be an array" {
		t.Fatalf("got %v", err)
	}
}
