package pca

import "testing"

func TestN8yInvCheckInvariantsRunCountCeiling(t *testing.T) {
	old := InvariantRegistry
	defer func() { InvariantRegistry = old }()
	InvariantRegistry = []InvariantCheck{}
	res, err := CheckInvariants(10_000_000, 9, false)
	if err != nil || len(res) != 0 {
		t.Fatalf("the ceiling itself is accepted: %v %v", res, err)
	}
	if _, err := CheckInvariants(10_000_001, 9, false); err == nil {
		t.Fatal("one above the ceiling is refused")
	}
}

// A one-capability chain has no parent to break: the attack is inapplicable and the property returns true instead of indexing past the end.
func TestN8yInvForgedChainNeverPanics(t *testing.T) {
	for s := uint64(1); s <= 1200; s++ {
		func() {
			defer func() {
				if x := recover(); x != nil {
					t.Errorf("seed %d panicked: %v", s, x)
				}
			}()
			InvForgedChainRejected(NewInvRng(s))
		}()
	}
}
