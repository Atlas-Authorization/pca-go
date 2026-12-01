package pca

import (
	"math"
	"testing"
)

type n4zBondSnapStore struct{ bond map[string]any }

func (s n4zBondSnapStore) Read(map[string]any) (map[string]any, error) {
	return map[string]any{"bond": s.bond}, nil
}
func (s n4zBondSnapStore) Deposit(string, float64) (float64, error) { return 0, nil }
func (s n4zBondSnapStore) Commit(map[string]any, float64) (map[string]any, error) {
	return nil, nil
}

func n4zSettleLedger(bond map[string]any) *StoreBondLedger {
	return &StoreBondLedger{store: n4zBondSnapStore{bond: bond}, clock: func() float64 { return 1 }}
}

// A settled bond with no stored record has nothing to replay: the standard refusal path runs, it never reads past the record list.
func TestN4zBondSettleOfASettledBondWithoutRecords(t *testing.T) {
	l := n4zSettleLedger(map[string]any{"claimId": "c", "status": "released", "records": []any{}})
	want := map[string]any{"k": "v"}
	plan := func(BondView, float64) (map[string]any, error) { return map[string]any{"record": want}, nil }
	got, err := l.settle("c", plan, nil)
	if err != nil || got["k"] != "v" {
		t.Fatalf("got %v %v", got, err)
	}
}

// A stored settlement record that cannot be compared with the replanned one surfaces the failure, not a silent re-plan.
func TestN4zBondSettleSurfacesAnUncomparableSettlement(t *testing.T) {
	stored := map[string]any{"claimId": "c", "split": math.NaN()}
	l := n4zSettleLedger(map[string]any{"claimId": "c", "status": "released", "records": []any{stored}})
	plan := func(BondView, float64) (map[string]any, error) {
		return map[string]any{"record": map[string]any{"claimId": "c", "split": math.NaN()}}, nil
	}
	got, err := l.settle("c", plan, nil)
	if err == nil || got != nil {
		t.Fatalf("got %v %v", got, err)
	}
}
