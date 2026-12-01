package pca

import "testing"

func TestN2xLearnerViewPErrorReturnsZero(t *testing.T) {
	v := NewIntentLearnerView(nil, nil)
	p, err := v.P("read", []int{0})
	if err == nil {
		t.Fatal("a view over no learner must error")
	}
	if p != 0 {
		t.Fatalf("p on error must be 0, got %v", p)
	}
}
