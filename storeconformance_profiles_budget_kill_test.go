package pca

import "testing"

// The budget and bond profiles run against the reference stores over a shared in-memory AtomicKV: every check must pass,
// including the reopen and crash checks (the kv outlives each client), so every reserve, settle, cap and race step is
// asserted against a correct store.

func budgetKvAdapter() ProfileAdapter[BudgetLedger] {
	yes := true
	return ProfileAdapter[BudgetLedger]{Name: "kv", Durable: &yes, Create: func() (*ProfileHandle[BudgetLedger], error) {
		kv := NewMemoryAtomicKV()
		mk := func() (BudgetLedger, error) { return NewKvBudgetLedger(kv, true) }
		l, err := mk()
		if err != nil {
			return nil, err
		}
		return &ProfileHandle[BudgetLedger]{Store: l, Reopen: mk, Crash: mk}, nil
	}}
}

func bondKvAdapter() ProfileAdapter[BondStore] {
	yes := true
	return ProfileAdapter[BondStore]{Name: "kv", Durable: &yes, Create: func() (*ProfileHandle[BondStore], error) {
		kv := NewMemoryAtomicKV()
		mk := func() (BondStore, error) { return NewKvBondStore(kv) }
		s, err := mk()
		if err != nil {
			return nil, err
		}
		return &ProfileHandle[BondStore]{Store: s, Reopen: mk, Crash: mk}, nil
	}}
}

func TestBudgetProfileAgainstTheReferenceLedger(t *testing.T) {
	rep := RunBudgetLedgerConformance(budgetKvAdapter(), nil)
	if !rep.OK() {
		t.Fatal(rep)
	}
	for _, c := range rep.Checks {
		if c.Status != "pass" {
			t.Fatalf("%s: %s %s", c.Name, c.Status, c.Note)
		}
	}
	if len(rep.Checks) != len(BudgetChecks) {
		t.Fatalf("ran %d of %d checks", len(rep.Checks), len(BudgetChecks))
	}
}

func TestBondProfileAgainstTheReferenceStore(t *testing.T) {
	rep := RunBondStoreConformance(bondKvAdapter(), nil)
	if !rep.OK() {
		t.Fatal(rep)
	}
	for _, c := range rep.Checks {
		if c.Status != "pass" {
			t.Fatalf("%s: %s %s", c.Name, c.Status, c.Note)
		}
	}
	if len(rep.Checks) != len(BondChecks) {
		t.Fatalf("ran %d of %d checks", len(rep.Checks), len(BondChecks))
	}
}
