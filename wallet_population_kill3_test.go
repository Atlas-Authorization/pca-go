package pca

import "testing"

func TestM2xWalletPriorTableIsCached(t *testing.T) {
	p, err := NewWalletPopulationPrior(map[string]any{}, 0.5)
	if err != nil {
		t.Fatal(err)
	}
	vs := &WalletVerb{}
	t1, e1 := p.table(vs)
	t2, e2 := p.table(vs)
	if e1 != nil || e2 != nil || t1 == nil || t1 != t2 {
		t.Fatalf("table must be built once per verb: %p %p %v %v", t1, t2, e1, e2)
	}
}
