package pca

import "testing"

// StoreErrorCode reads a budget-ledger error's own code.
func TestP6xStoreErrorCodeBudgetLedger(t *testing.T) {
	if got := StoreErrorCode(&BudgetLedgerError{Code: "BUDGET_X", Message: "m"}); got != "BUDGET_X" {
		t.Fatalf("%q", got)
	}
}
