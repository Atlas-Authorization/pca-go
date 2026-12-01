package pca

import "testing"

// An over-budget charge on a scaled (request) budget poisons it: a later cheap charge is refused too.
func TestN4xRegexBudgetPoisonScaled(t *testing.T) {
	b := &regexBudget{scale: regexRequestScale}
	if b.chargeProg(1, 1, maxRegexStepsPerDoc*regexRequestScale) {
		t.Fatal("over-budget charge must be refused")
	}
	if b.chargeProg(1, 1, 0) {
		t.Fatal("a cheap charge after an over-budget one must stay refused")
	}
	if b.refusals != 2 {
		// the second refusal comes from the poisoned evaluation counter
		t.Fatalf("refusals = %d, want 2", b.refusals)
	}
}
