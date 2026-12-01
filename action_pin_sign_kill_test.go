package pca

import "testing"

func TestSignRegistryDocPropagatesSignerError(t *testing.T) {
	out, err := SignRegistryDoc("d", map[string]any{"a": "b"}, "kid", nil, nil)
	if err == nil || out != nil {
		t.Fatalf("a missing signing key must be an error, got %v %v", out, err)
	}
}

func TestSignReapprovalRejectsUncanonicalGrant(t *testing.T) {
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	rec := map[string]any{"ns": "n", "verb": "v", "from": "a", "to": "b", "class": "c", "reasons": []any{"r"}}
	// a lone surrogate has no canonical form: the body must not be signed
	out, err := SignReapproval("\xed\xa0\x80", rec, kp)
	if err == nil || out != nil {
		t.Fatalf("an uncanonical grant id must be an error, got %v %v", out, err)
	}
	if ok, err2 := SignReapproval("g", rec, kp); err2 != nil || ok["sig"] == nil {
		t.Fatalf("valid reapproval must sign: %v", err2)
	}
}
