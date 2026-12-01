package pca

import "testing"

// More inputs than veto entries: the missing veto slots mean "no veto", never an out-of-range read.
func TestP8xRuleAdmitsMoreInputsThanVetoEntries(t *testing.T) {
	n := map[string]any{"veto": []any{false}, "weights": []any{1.0, 1.0}, "threshold": 2.0}
	if !ixRuleAdmits(n, []any{true, true}) {
		t.Fatalf("both inputs admit, weight 2 meets threshold 2")
	}
	if ixRuleAdmits(n, []any{true, false}) {
		t.Fatalf("weight 1 is below threshold 2")
	}
}

// Two different unknown reversibilities rank equal; the first one stays.
func TestP8xCommonRefinementEqualSeverityKeepsFirst(t *testing.T) {
	r := ixCommonRefinement([]any{l4Omega("weird", []any{}), l4Omega("odd", []any{})})
	if got := ixM(ixL(r["verbs"])[0])["reversibility"]; got != "weird" {
		t.Fatalf("got %v", got)
	}
}

// Dimensions that share a path (listed twice in one space) keep their input order when sorted.
func TestP8xCommonRefinementEqualPathDimsKeepOrder(t *testing.T) {
	a := l4Omega("reversible", []any{}, l4CatDim(l4Val("exact", "A")), l4CatDim(l4Val("exact", "B")))
	r := ixCommonRefinement([]any{a})
	dims := ixL(ixM(ixL(r["verbs"])[0])["dims"])
	if len(dims) != 2 {
		t.Fatalf("dims: %v", dims)
	}
	if v := ixM(ixL(ixM(dims[0])["values"])[0])["value"]; v != "A" {
		t.Fatalf("first dim value %v", v)
	}
	if v := ixM(ixL(ixM(dims[1])["values"])[0])["value"]; v != "B" {
		t.Fatalf("second dim value %v", v)
	}
}
