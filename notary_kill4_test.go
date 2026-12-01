package pca

import "testing"

func TestP5xFactRefRefusalsReturnNoReference(t *testing.T) {
	ref, err := FactRef("x")
	if ref != "" || err == nil || err.Error() != "factRef: attestation must be an object" {
		t.Fatalf("non-object: %q %v", ref, err)
	}
	ref, err = FactRef(map[string]any{"session": map[string]any{}, "notary": "n"})
	if ref != "" || err == nil || err.Error() != "canonicalize: unsupported type undefined" {
		t.Fatalf("missing sig: %q %v", ref, err)
	}
}

func TestP5xIsAttestedFactCaveatNeedsAnObject(t *testing.T) {
	if IsAttestedFactCaveat("attested_fact") || IsAttestedFactCaveat(nil) {
		t.Fatal("a non-object is no caveat")
	}
}

func TestP5xVerifyDisclosedFieldNeedsTheValueMember(t *testing.T) {
	key := killFixKey("notary")
	proof := map[string]any{"index": nyNum(0), "size": nyNum(1), "path": []any{}}
	att := nywResigned(t, key, nyLeafObject([]any{"a"}, nil, "s")) // the committed leaf holds a null value
	if !VerifyDisclosedField(att, map[string]any{"path": []any{"a"}, "value": nil, "salt": "s", "proof": proof}, key) {
		t.Fatal("the hand-built null-value disclosure must verify")
	}
	if VerifyDisclosedField(att, map[string]any{"path": []any{"a"}, "salt": "s", "proof": proof}, key) {
		t.Fatal("a disclosure without a value member must fail")
	}
}
