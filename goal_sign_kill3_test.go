package pca

import "testing"

func TestM6xGoalKpKeyPairIsReturnedAsIs(t *testing.T) {
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if got := goalKp(kp); got != kp {
		t.Fatalf("a KeyPair is its own signer: %v", got)
	}
	if !gskPanics(func() { goalKp(5) }) {
		t.Error("a number is no signer secret")
	}
	if !gskPanics(func() { goalKp(nil) }) {
		t.Error("nil is no signer secret")
	}
}

func TestM6xGoalSuiteOfSingleArgument(t *testing.T) {
	so := &SuiteOpts{Alg: "ml-dsa-65"}
	if got := goalSuiteOf([]any{so}); got != so {
		t.Fatalf("one SuiteOpts is the suite: %v", got)
	}
	if got := goalSuiteOf([]any{nil}); got != nil {
		t.Fatalf("nil is the default suite: %v", got)
	}
	if got := goalSuiteOf([]any{anlUndef}); got != nil {
		t.Fatalf("undefined is the default suite: %v", got)
	}
	if !gskPanics(func() { goalSuiteOf([]any{"junk"}) }) {
		t.Error("a lone string is not a suite")
	}
}

func TestM6xGoalSuiteOfUndefinedPairMembersAreEmpty(t *testing.T) {
	for name, rest := range map[string][]any{"undefined alg": {anlUndef, nil}, "undefined key": {nil, anlUndef}, "both undefined": {anlUndef, anlUndef}} {
		var got *SuiteOpts
		if gskPanics(func() { got = goalSuiteOf(rest) }) {
			t.Errorf("%s: an undefined member is an absent one, not an error", name)
		}
		if got != nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
