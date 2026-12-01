package pca

import "testing"

// Both inputs must be lists: a non-list on either side is refused even when the empty budget proof would otherwise verify.
func TestP8xVerifyAttestedBudgetNeedsBothLists(t *testing.T) {
	proof, err := ProveBudget(nil, nil, float64(10))
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyAttestedBudget([]any{}, []any{}, "", float64(10), proof) {
		t.Fatal("precondition: the empty attested budget verifies")
	}
	if VerifyAttestedBudget("x", []any{}, "", float64(10), proof) {
		t.Fatal("non-list items accepted")
	}
	if VerifyAttestedBudget([]any{}, "x", "", float64(10), proof) {
		t.Fatal("non-list digests accepted")
	}
}
